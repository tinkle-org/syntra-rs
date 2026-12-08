use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

use syntra_core::{secure_channel, ErrorCode};

use super::{
    client::{connect_tcp, TcpClientConfig},
    host::{
        listen_tcp, listen_tcp_with_request_policy, Admission, BoundPeer, HostCallbacks, KeyLookup,
        MethodRule, RpcReply, TcpHost, TcpHostConfig, VerifiedChannel, WorkContext,
    },
    request_policy::{
        RequestPolicyCallbacks, TcpRequestPolicy, TerminalClaim, TerminalDecision,
        TerminalEvidence, TerminalMethod,
    },
    CallbackError, Cancellation, ChannelMode, TransportError,
};

mod host_lifecycle;

const ECHO: &str = "/fixture.Transport/Echo";
const FAIL: &str = "/fixture.Transport/Fail";
const WITHDRAW: &str = "/fixture.Transport/Withdraw";
const PRINCIPAL: &str = "fixture-principal";
const LOOKUP_KEY: [u8; 32] = [7; 32];
const RETIRE: &str = "/fixture.Transport/Retire";

#[derive(Default)]
struct RequestHooks {
    committed: Arc<Mutex<Vec<(u64, TerminalClaim)>>>,
    blocked_commit: Option<CallbackGate<Arc<WorkContext>>>,
    blocked_classifier: Option<CallbackGate<Arc<WorkContext>>>,
    wrong_owner: bool,
    revoked_peer: Arc<AtomicU64>,
}

impl RequestPolicyCallbacks for RequestHooks {
    fn request_cap(
        &self,
        ctx: Arc<WorkContext>,
        _: BoundPeer,
        _: String,
        payload: Vec<u8>,
    ) -> Result<Option<u32>, CallbackError> {
        if let Some((start, release)) = &self.blocked_classifier {
            start.send(ctx).unwrap();
            let _ = release.lock().unwrap().recv_timeout(Duration::from_secs(5));
        }
        Ok(match payload.as_slice() {
            b"zero" => Some(0),
            b"short" => Some(150),
            _ => None,
        })
    }

    fn prepare_terminal(
        &self,
        _: Arc<WorkContext>,
        _: BoundPeer,
        method: String,
        payload: Vec<u8>,
    ) -> Result<TerminalDecision, CallbackError> {
        Ok(match (method.as_str(), payload.as_slice()) {
            (RETIRE, b"yes") | (ECHO, b"wrapped") => TerminalDecision::Retire {
                expected_revision: 7,
                operation: payload,
            },
            (RETIRE, _) => TerminalDecision::Reject,
            _ => TerminalDecision::PassThrough,
        })
    }

    fn observe_terminal(
        &self,
        _: Arc<WorkContext>,
        channel: VerifiedChannel,
        _: Option<TerminalClaim>,
    ) -> Result<TerminalEvidence, CallbackError> {
        if self.revoked_peer.load(Ordering::Acquire) == channel.peer_id {
            return Ok(TerminalEvidence::HardDenied);
        }
        let committed = self.committed.lock().unwrap();
        Ok(
            match committed.iter().find(|(peer, _)| *peer == channel.peer_id) {
                Some((_, stored)) => TerminalEvidence::OwnedOutcome {
                    reservation: if self.wrong_owner {
                        vec![0xff; 32]
                    } else {
                        stored.reservation.clone()
                    },
                    expected_revision: stored.expected_revision,
                    revision: 8,
                    outcome_id: if stored.operation == b"wrapped" { 2 } else { 1 },
                },
                None => TerminalEvidence::Active { revision: 7 },
            },
        )
    }

    fn commit_terminal(
        &self,
        ctx: Arc<WorkContext>,
        channel: VerifiedChannel,
        claim: TerminalClaim,
    ) -> Result<(), CallbackError> {
        if let Some((start, release)) = &self.blocked_commit {
            start.send(ctx).unwrap();
            let _ = release.lock().unwrap().recv_timeout(Duration::from_secs(5));
        }
        self.committed
            .lock()
            .unwrap()
            .push((channel.peer_id, claim));
        Ok(())
    }
}

/// Enabling terminal support does not let a revoked Returning peer use ordinary methods.
#[test]
fn terminal_authority_fences_ordinary_traffic_on_revocation() {
    let hooks = RequestHooks::default();
    let revoked = hooks.revoked_peer.clone();
    let (host, pin, admitted) = policy_host(request_policy(true), hooks, None);
    let peer = connect_tcp(
        client_config(&host, pin, ChannelMode::Returning),
        Cancellation::new(),
    )
    .unwrap();
    let peer_id = admitted
        .recv_timeout(Duration::from_secs(1))
        .unwrap()
        .peer_id;
    let sibling = connect_tcp(
        client_config(&host, pin, ChannelMode::Returning),
        Cancellation::new(),
    )
    .unwrap();
    assert_eq!(
        peer.call(ECHO.into(), b"active".to_vec(), 1000, Cancellation::new())
            .unwrap(),
        b"active"
    );
    revoked.store(peer_id, Ordering::Release);
    let end = Instant::now() + Duration::from_secs(2);
    while !peer.is_closed() && Instant::now() < end {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        peer.is_closed(),
        "idle authority must withdraw a revoked binding"
    );
    assert!(peer
        .call(ECHO.into(), vec![], 1000, Cancellation::new())
        .is_err());
    assert_eq!(
        sibling
            .call(
                ECHO.into(),
                b"live sibling".to_vec(),
                1000,
                Cancellation::new()
            )
            .unwrap(),
        b"live sibling"
    );
    host.close(2000).unwrap();
    peer.close().unwrap();
    sibling.close().unwrap();
}

fn request_policy(terminal: bool) -> TcpRequestPolicy {
    TcpRequestPolicy {
        budget_methods: vec![ECHO.into()],
        terminal_methods: if terminal {
            vec![
                TerminalMethod {
                    method: RETIRE.into(),
                    payloads: vec![b"direct".to_vec()],
                },
                TerminalMethod {
                    method: ECHO.into(),
                    payloads: vec![b"unused".to_vec(), b"wrapped-reply".to_vec()],
                },
            ]
        } else {
            vec![]
        },
    }
}

fn policy_host(
    policy: TcpRequestPolicy,
    request_hooks: RequestHooks,
    blocked_handler: Option<CallbackGate<Arc<WorkContext>>>,
) -> (Arc<TcpHost>, [u8; 32], mpsc::Receiver<VerifiedChannel>) {
    let (key, pin) = secure_channel::generate_server_key().unwrap();
    let mut config = host_config(key);
    config
        .method_rules
        .push(rule(ChannelMode::Returning, RETIRE, Admission::Allow));
    let (may_admit, admitted) = mpsc::channel();
    let host = listen_tcp_with_request_policy(
        config,
        Box::new(Hooks {
            may_admit,
            blocked_lookup: None,
            blocked_admit: None,
            blocked_handler,
        }),
        policy,
        Box::new(request_hooks),
    )
    .unwrap();
    (host, pin, admitted)
}

/// The cap reaches the original request context; late execution stays joined.
#[test]
fn receipt_cap_bounds_foreign_handler_without_renewing_timeout() {
    let (started, entered) = mpsc::channel();
    let (release, waiting) = mpsc::channel();
    let (host, pin, _admitted) = policy_host(
        request_policy(false),
        RequestHooks::default(),
        Some((started, Mutex::new(waiting))),
    );
    let client = connect_tcp(
        client_config(&host, pin, ChannelMode::Returning),
        Cancellation::new(),
    )
    .unwrap();
    assert!(matches!(
        client.call(ECHO.into(), b"zero".to_vec(), 1500, Cancellation::new()),
        Err(TransportError::RemoteRpc { code: 4, .. })
    ));
    assert!(entered.try_recv().is_err());
    let caller = client.clone();
    let call = thread::spawn(move || {
        caller.call(ECHO.into(), b"short".to_vec(), 1500, Cancellation::new())
    });
    let ctx = entered.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(ctx.remaining_millis() <= 150);
    assert!(matches!(
        call.join().unwrap(),
        Err(TransportError::RemoteRpc { code: 4, .. })
    ));
    assert!(ctx.is_cancelled());
    assert!(matches!(
        host.close(20),
        Err(TransportError::ShutdownIncomplete)
    ));
    release.send(()).unwrap();
    host.close(2000).unwrap();
    client.close().unwrap();
}

/// A blocked timing selector denies rather than dispatching with a larger budget.
#[test]
fn late_classifier_result_is_discarded_and_worker_is_joined() {
    let (started, entered) = mpsc::channel();
    let (release, waiting) = mpsc::channel();
    let (host, pin, _admitted) = policy_host(
        request_policy(false),
        RequestHooks {
            blocked_classifier: Some((started, Mutex::new(waiting))),
            ..Default::default()
        },
        None,
    );
    let client = connect_tcp(
        client_config(&host, pin, ChannelMode::Returning),
        Cancellation::new(),
    )
    .unwrap();
    let caller = client.clone();
    let call = thread::spawn(move || {
        caller.call(ECHO.into(), b"ignored".to_vec(), 1500, Cancellation::new())
    });
    let ctx = entered.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(matches!(
        call.join().unwrap(),
        Err(TransportError::RemoteRpc { code: 7, .. })
    ));
    assert!(ctx.is_cancelled());
    assert!(matches!(
        host.close(20),
        Err(TransportError::ShutdownIncomplete)
    ));
    release.send(()).unwrap();
    host.close(2000).unwrap();
    client.close().unwrap();
}

/// Direct and multiplexed terminal requests return only predeclared, owned results.
#[test]
fn terminal_receipt_retires_only_its_peer_and_uses_durable_outcome() {
    for (method, payload, reply) in [
        (RETIRE, &b"yes"[..], &b"direct"[..]),
        (ECHO, &b"wrapped"[..], &b"wrapped-reply"[..]),
    ] {
        let hooks = RequestHooks::default();
        let committed = hooks.committed.clone();
        let (host, pin, admitted) = policy_host(request_policy(true), hooks, None);
        let client = connect_tcp(
            client_config(&host, pin, ChannelMode::Returning),
            Cancellation::new(),
        )
        .unwrap();
        let origin = admitted.recv_timeout(Duration::from_secs(1)).unwrap();
        let sibling = connect_tcp(
            client_config(&host, pin, ChannelMode::Returning),
            Cancellation::new(),
        )
        .unwrap();
        assert!(client
            .call(RETIRE.into(), b"bad".to_vec(), 1500, Cancellation::new())
            .is_err());
        assert!(committed.lock().unwrap().is_empty());
        assert_eq!(
            client
                .call(method.into(), payload.to_vec(), 1500, Cancellation::new())
                .unwrap(),
            reply
        );
        assert!(client
            .call(ECHO.into(), vec![], 1000, Cancellation::new())
            .is_err());
        assert_eq!(
            sibling
                .call(ECHO.into(), b"sibling".to_vec(), 1000, Cancellation::new())
                .unwrap(),
            b"sibling"
        );
        {
            let committed = committed.lock().unwrap();
            assert_eq!(committed.len(), 1);
            let (peer, claim) = &committed[0];
            assert_eq!(*peer, origin.peer_id);
            assert_eq!(claim.method, method);
            assert_eq!(claim.operation, payload);
            assert_eq!(claim.reservation.len(), 32);
        }
        host.close(2000).expect("join terminal fixture host");
        client.close().expect("join retiring client");
        sibling.close().expect("join sibling client");
    }
}

/// Persisting an effect is insufficient without fresh evidence for the reservation.
#[test]
fn terminal_reply_is_suppressed_when_authority_reports_the_wrong_owner() {
    let hooks = RequestHooks {
        wrong_owner: true,
        ..Default::default()
    };
    let committed = hooks.committed.clone();
    let (host, pin, _admitted) = policy_host(request_policy(true), hooks, None);
    let client = connect_tcp(
        client_config(&host, pin, ChannelMode::Returning),
        Cancellation::new(),
    )
    .unwrap();
    // The host closes the socket without replying, so the in-flight call sees transport loss.
    let result = client.call(RETIRE.into(), b"yes".to_vec(), 1500, Cancellation::new());
    assert!(
        matches!(result, Err(TransportError::Unavailable)),
        "expected transport loss instead of a terminal reply, got {result:?}"
    );
    assert_eq!(committed.lock().unwrap().len(), 1);
    assert!(client
        .call(ECHO.into(), vec![], 1000, Cancellation::new())
        .is_err());
    host.close(2000).unwrap();
    client.close().unwrap();
}

/// The cutoff can retire the socket without disowning an uncooperative commit.
#[test]
fn terminal_cutoff_stops_receipt_but_joins_the_late_commit() {
    let (started, entered) = mpsc::channel();
    let (release, waiting) = mpsc::channel();
    let hooks = RequestHooks {
        blocked_commit: Some((started, Mutex::new(waiting))),
        ..Default::default()
    };
    let committed = hooks.committed.clone();
    let (host, pin, _admitted) = policy_host(request_policy(true), hooks, None);
    let client = connect_tcp(
        client_config(&host, pin, ChannelMode::Returning),
        Cancellation::new(),
    )
    .unwrap();
    let caller = client.clone();
    let call = thread::spawn(move || {
        caller.call(RETIRE.into(), b"yes".to_vec(), 1000, Cancellation::new())
    });
    let context = entered.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(call.join().unwrap().is_err());
    assert!(context.is_cancelled());
    assert!(committed.lock().unwrap().is_empty());
    assert!(matches!(
        host.close(20),
        Err(TransportError::ShutdownIncomplete)
    ));
    release.send(()).unwrap();
    host.close(2000).unwrap();
    assert_eq!(committed.lock().unwrap().len(), 1);
    assert!(client
        .call(ECHO.into(), vec![], 1000, Cancellation::new())
        .is_err());
    client.close().unwrap();
}

type CallbackGate<T> = (mpsc::Sender<T>, Mutex<mpsc::Receiver<()>>);

struct Hooks {
    may_admit: mpsc::Sender<VerifiedChannel>,
    // Holds the lookup inside foreign work until the test releases it.
    blocked_lookup: Option<CallbackGate<()>>,
    blocked_admit: Option<CallbackGate<Arc<WorkContext>>>,
    blocked_handler: Option<CallbackGate<Arc<WorkContext>>>,
}

impl HostCallbacks for Hooks {
    fn lookup_key(
        &self,
        _: Arc<WorkContext>,
        hint: KeyLookup,
    ) -> Result<Option<Vec<u8>>, CallbackError> {
        if let Some((started, release)) = &self.blocked_lookup {
            started.send(()).ok();
            let _ = release.lock().unwrap().recv_timeout(Duration::from_secs(5));
        }
        Ok((hint.epoch == 1 && hint.handle == [1; 8]).then(|| LOOKUP_KEY.to_vec()))
    }

    fn admit(
        &self,
        ctx: Arc<WorkContext>,
        channel: VerifiedChannel,
        credential: Vec<u8>,
    ) -> Result<Option<String>, CallbackError> {
        if ctx.is_cancelled() {
            return Ok(None);
        }
        let subject = match credential.as_slice() {
            b"loopback" => PRINCIPAL,
            b"blocked-admit" => {
                let (started, release) =
                    self.blocked_admit.as_ref().ok_or(CallbackError::Failed)?;
                started.send(ctx).map_err(|_| CallbackError::Failed)?;
                release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(|_| CallbackError::Failed)?;
                // A late success must not establish a session.
                return Ok(Some(PRINCIPAL.into()));
            }
            b"other-principal" => "other-principal",
            _ => return Ok(None),
        };
        self.may_admit
            .send(channel)
            .map_err(|_| CallbackError::Failed)?;
        Ok(Some(subject.into()))
    }

    fn binding_active(&self, _: VerifiedChannel) -> Result<bool, CallbackError> {
        Ok(true)
    }

    fn handle(
        &self,
        ctx: Arc<WorkContext>,
        peer: BoundPeer,
        method: String,
        payload: Vec<u8>,
    ) -> Result<RpcReply, CallbackError> {
        assert_eq!(peer.principal, PRINCIPAL);
        if method == FAIL {
            let bytes = payload.try_into().map_err(|_| CallbackError::Failed)?;
            return Ok(RpcReply::Error {
                code: i32::from_be_bytes(bytes),
                message: "fixture failure".into(),
            });
        }
        assert_eq!(method, ECHO);
        if let Some((started, release)) = &self.blocked_handler {
            started.send(ctx).map_err(|_| CallbackError::Failed)?;
            release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| CallbackError::Failed)?;
        }
        Ok(RpcReply::Payload { bytes: payload })
    }
}

fn rule(mode: ChannelMode, method: &str, admission: Admission) -> MethodRule {
    MethodRule {
        principal: PRINCIPAL.into(),
        mode,
        method: method.into(),
        admission,
    }
}

fn host_config(key: secure_channel::Secret32) -> TcpHostConfig {
    TcpHostConfig {
        address: "127.0.0.1:0".into(),
        modes: vec![ChannelMode::Bootstrap, ChannelMode::Returning],
        scope: "fixture".into(),
        server_key_id: 5,
        server_private_key: key.expose().to_vec(),
        max_connections: 4,
        attempt_timeout_ms: 2000,
        method_rules: vec![
            rule(ChannelMode::Returning, ECHO, Admission::Allow),
            rule(ChannelMode::Bootstrap, ECHO, Admission::Allow),
            rule(ChannelMode::Returning, WITHDRAW, Admission::Withdraw),
            rule(ChannelMode::Bootstrap, WITHDRAW, Admission::Deny),
        ],
    }
}

fn client_config(host: &TcpHost, pin: [u8; 32], mode: ChannelMode) -> TcpClientConfig {
    let returning = mode == ChannelMode::Returning;
    TcpClientConfig {
        address: host.local_address(),
        mode,
        scope: "fixture".into(),
        server_key_id: 5,
        server_public_key: pin.to_vec(),
        handle: vec![u8::from(returning); 8],
        epoch: u64::from(returning),
        authorization_key: returning.then(|| LOOKUP_KEY.to_vec()),
        credential: b"loopback".to_vec(),
        attempt_timeout_ms: 2000,
    }
}

#[test]
fn dual_mode_joins_and_directs_notifications_without_falling_back() {
    let (key, pin) = secure_channel::generate_server_key().unwrap();
    let (may_admit, admitted) = mpsc::channel();
    let host = listen_tcp(
        host_config(key),
        Box::new(Hooks {
            may_admit,
            blocked_lookup: None,
            blocked_admit: None,
            blocked_handler: None,
        }),
    )
    .unwrap();
    let mut wrong = client_config(&host, pin, ChannelMode::Returning);
    wrong.authorization_key = Some(vec![8; 32]);
    assert!(connect_tcp(wrong, Cancellation::new()).is_err());
    let boot = connect_tcp(
        client_config(&host, pin, ChannelMode::Bootstrap),
        Cancellation::new(),
    )
    .unwrap();
    let returning = connect_tcp(
        client_config(&host, pin, ChannelMode::Returning),
        Cancellation::new(),
    )
    .unwrap();
    let boot_peer = admitted.recv_timeout(Duration::from_secs(1)).unwrap();
    let ret_peer = admitted.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(boot_peer.mode == ChannelMode::Bootstrap && ret_peer.mode == ChannelMode::Returning);
    assert_ne!(boot_peer.handshake_hash, ret_peer.handshake_hash);
    assert_eq!(
        returning
            .call(ECHO.into(), b"opaque".to_vec(), 500, Cancellation::new())
            .unwrap(),
        b"opaque"
    );
    assert!(matches!(
        boot.call(
            "/fixture.Transport/Denied".into(),
            vec![],
            500,
            Cancellation::new()
        ),
        Err(TransportError::RemoteRpc { code: 7, .. })
    ));
    assert!(matches!(
        boot.call(WITHDRAW.into(), vec![], 500, Cancellation::new()),
        Err(TransportError::RemoteRpc { code: 7, .. })
    ));
    assert_eq!(
        boot.call(ECHO.into(), vec![1], 500, Cancellation::new())
            .unwrap(),
        vec![1]
    );
    let mut other = client_config(&host, pin, ChannelMode::Returning);
    other.credential = b"other-principal".to_vec();
    let other = connect_tcp(other, Cancellation::new()).unwrap();
    assert!(matches!(
        other.call(ECHO.into(), vec![], 500, Cancellation::new()),
        Err(TransportError::RemoteRpc { code: 7, .. })
    ));
    other.close().unwrap();
    let cancelled = Cancellation::new();
    cancelled.cancel();
    assert!(matches!(
        returning.call(ECHO.into(), vec![], 500, cancelled),
        Err(TransportError::Cancelled)
    ));
    host.notify(ret_peer.peer_id, vec![42], 500, Cancellation::new())
        .unwrap();
    assert_eq!(
        returning
            .next_notification(500, Cancellation::new())
            .unwrap()
            .payload,
        Some(vec![42])
    );
    assert!(matches!(
        boot.next_notification(20, Cancellation::new()),
        Err(TransportError::DeadlineExceeded)
    ));
    let withdrawn = returning.call(WITHDRAW.into(), vec![], 500, Cancellation::new());
    // rc.9 only makes a best effort to deliver the rejection before closing.
    assert!(
        matches!(
            withdrawn,
            Err(TransportError::RemoteRpc { code: 16, .. }
                | TransportError::Unavailable
                | TransportError::Closed)
        ),
        "withdrawal result: {withdrawn:?}"
    );
    let start = Instant::now();
    while !returning.is_closed() {
        assert!(start.elapsed() < Duration::from_secs(2));
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        boot.call(ECHO.into(), vec![2], 500, Cancellation::new())
            .unwrap(),
        vec![2]
    );
    host.disconnect(boot_peer.peer_id, 2000).unwrap();
    returning.close().unwrap();
    boot.close().unwrap();
    host.close(2000).unwrap();
    host.close(2000).unwrap();
}

#[test]
fn host_callback_replies_require_a_registered_nonzero_error_code() {
    let (key, pin) = secure_channel::generate_server_key().unwrap();
    let (may_admit, _admitted) = mpsc::channel();
    let mut config = host_config(key);
    config
        .method_rules
        .push(rule(ChannelMode::Bootstrap, FAIL, Admission::Allow));
    let host = listen_tcp(
        config,
        Box::new(Hooks {
            may_admit,
            blocked_lookup: None,
            blocked_admit: None,
            blocked_handler: None,
        }),
    )
    .unwrap();
    let client = connect_tcp(
        client_config(&host, pin, ChannelMode::Bootstrap),
        Cancellation::new(),
    )
    .unwrap();
    let unknown = ErrorCode::Unknown;
    for (code, expected_code, expected_message) in [
        (unknown.as_i32(), unknown, "fixture failure"),
        (1000, ErrorCode::Internal, "invalid handler error code"),
        (0, ErrorCode::Internal, "invalid handler error code"),
    ] {
        let error = client
            .call(
                FAIL.into(),
                code.to_be_bytes().to_vec(),
                1000,
                Cancellation::new(),
            )
            .unwrap_err();
        assert!(
            matches!(
                &error,
                TransportError::RemoteRpc { code, raw_code: None, message }
                    if *code == expected_code.as_i32() && message == expected_message
            ),
            "unexpected result for callback code {code}: {error:?}"
        );
    }
    client.close().unwrap();
    host.close(2000).unwrap();
}

#[test]
fn blocked_preproof_lookup_keeps_shutdown_incomplete_until_joined() {
    let (key, pin) = secure_channel::generate_server_key().unwrap();
    let (may_admit, admitted) = mpsc::channel();
    let (started, entry) = mpsc::channel();
    let (release, blocked) = mpsc::channel();
    let host = listen_tcp(
        host_config(key),
        Box::new(Hooks {
            may_admit,
            blocked_lookup: Some((started, Mutex::new(blocked))),
            blocked_admit: None,
            blocked_handler: None,
        }),
    )
    .unwrap();
    let config = client_config(&host, pin, ChannelMode::Returning);
    let dial = thread::spawn(|| connect_tcp(config, Cancellation::new()));
    entry.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(matches!(
        host.close(25),
        Err(TransportError::ShutdownIncomplete)
    ));
    assert!(admitted.try_recv().is_err());
    release.send(()).unwrap();
    assert!(dial.join().unwrap().is_err());
    host.close(2000).unwrap();
}

#[test]
fn expired_admission_drops_the_attempt_but_is_joined_before_close_succeeds() {
    let (key, pin) = secure_channel::generate_server_key().unwrap();
    let (may_admit, _admitted) = mpsc::channel();
    let (started, entry) = mpsc::channel();
    let (release, blocked) = mpsc::channel();
    let mut config = host_config(key);
    config.attempt_timeout_ms = 500;
    let host = listen_tcp(
        config,
        Box::new(Hooks {
            may_admit,
            blocked_lookup: None,
            blocked_admit: Some((started, Mutex::new(blocked))),
            blocked_handler: None,
        }),
    )
    .unwrap();
    let mut config = client_config(&host, pin, ChannelMode::Bootstrap);
    config.credential = b"blocked-admit".to_vec();
    let (done, result) = mpsc::channel();
    let dial = thread::spawn(move || done.send(connect_tcp(config, Cancellation::new())).unwrap());
    let context = entry.recv_timeout(Duration::from_secs(1)).unwrap();
    // Require a result before the dialer's own 2 s deadline and before releasing Admit.
    assert!(result
        .recv_timeout(Duration::from_millis(1500))
        .unwrap()
        .is_err());
    assert!(context.is_cancelled());
    assert!(host.peer_ids().is_empty());
    assert!(matches!(
        host.close(25),
        Err(TransportError::ShutdownIncomplete)
    ));
    release.send(()).unwrap();
    dial.join().unwrap();
    host.close(2000).unwrap();
}

#[test]
fn invalid_or_ambiguous_method_policies_are_rejected() {
    let cases = [
        vec![rule(
            ChannelMode::Bootstrap,
            "invalid method",
            Admission::Allow,
        )],
        vec![MethodRule {
            principal: "anonymous".into(),
            ..rule(ChannelMode::Bootstrap, ECHO, Admission::Allow)
        }],
        vec![
            rule(ChannelMode::Bootstrap, ECHO, Admission::Allow),
            rule(ChannelMode::Bootstrap, ECHO, Admission::Withdraw),
        ],
        (0..257)
            .map(|i| {
                rule(
                    ChannelMode::Bootstrap,
                    &format!("/fixture.Transport/Method{i}"),
                    Admission::Allow,
                )
            })
            .collect(),
    ];
    for rules in cases {
        let (key, _) = secure_channel::generate_server_key().unwrap();
        let (may_admit, _admitted) = mpsc::channel();
        let mut config = host_config(key);
        config.method_rules = rules;
        assert!(matches!(
            listen_tcp(
                config,
                Box::new(Hooks {
                    may_admit,
                    blocked_lookup: None,
                    blocked_admit: None,
                    blocked_handler: None,
                }),
            ),
            Err(TransportError::InvalidArgument)
        ));
    }
}

#[test]
fn inflight_cancel_is_advisory_and_close_joins_the_actual_handler() {
    let (key, pin) = secure_channel::generate_server_key().unwrap();
    let (may_admit, _admitted) = mpsc::channel();
    let (started, entry) = mpsc::channel();
    let (release, blocked) = mpsc::channel();
    let host = listen_tcp(
        host_config(key),
        Box::new(Hooks {
            may_admit,
            blocked_lookup: None,
            blocked_admit: None,
            blocked_handler: Some((started, Mutex::new(blocked))),
        }),
    )
    .unwrap();
    let client = connect_tcp(
        client_config(&host, pin, ChannelMode::Bootstrap),
        Cancellation::new(),
    )
    .unwrap();
    let cancel = Cancellation::new();
    let call = {
        let client = client.clone();
        let cancel = cancel.clone();
        thread::spawn(move || client.call(ECHO.into(), vec![], 2000, cancel))
    };
    let context = entry.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(!context.is_cancelled());
    cancel.cancel();
    assert!(matches!(
        call.join().unwrap(),
        Err(TransportError::Cancelled)
    ));
    let start = Instant::now();
    while !context.is_cancelled() {
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "missing advisory Cancel at host"
        );
        thread::sleep(Duration::from_millis(5));
    }
    assert!(matches!(
        host.close(25),
        Err(TransportError::ShutdownIncomplete)
    ));
    release.send(()).unwrap();
    host.close(2000).unwrap();
    client.close().unwrap();
}

#[test]
fn empty_method_policy_denies_without_dispatch() {
    let (key, pin) = secure_channel::generate_server_key().unwrap();
    let (may_admit, _admitted) = mpsc::channel();
    let (started, entry) = mpsc::channel();
    let (release, blocked) = mpsc::channel();
    // Observe any unexpected handler entry without blocking it.
    drop(release);
    let mut config = host_config(key);
    config.method_rules.clear();
    let host = listen_tcp(
        config,
        Box::new(Hooks {
            may_admit,
            blocked_lookup: None,
            blocked_admit: None,
            blocked_handler: Some((started, Mutex::new(blocked))),
        }),
    )
    .unwrap();
    let client = connect_tcp(
        client_config(&host, pin, ChannelMode::Returning),
        Cancellation::new(),
    )
    .unwrap();
    assert!(matches!(
        client.call(ECHO.into(), vec![], 500, Cancellation::new()),
        Err(TransportError::RemoteRpc { code: 7, .. })
    ));
    client.close().unwrap();
    host.close(2000).unwrap();
    assert!(entry.try_recv().is_err(), "denied request reached Handle");
}
