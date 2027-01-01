use std::{
    net::TcpStream,
    sync::atomic::{AtomicBool, AtomicUsize},
};

use super::super::{
    client::TcpClient,
    host::{
        listen_tcp_with_host_policy, CancelObserver, HostPolicyCallbacks, TcpHostLimits, TcpPeer,
    },
};
use super::*;

const PUBLIC: &str = "/fixture.Transport/Public";
const WAIT: Duration = Duration::from_secs(2);
const JOIN_MS: u32 = 2000;

type WorkGate = CallbackGate<Arc<WorkContext>>;

enum Pause {
    Lookup(WorkGate),
    Admit(WorkGate),
    Authorize {
        gate: WorkGate,
        withdraws: bool,
    },
    /// Holds `handle` open so cancellation observers can be exercised deterministically.
    Handle(WorkGate),
}

struct LiveHooks {
    accepted: mpsc::Sender<Arc<TcpPeer>>,
    /// Receives peer IDs observed by `HostPolicyCallbacks::on_peer_closed`.
    closed: mpsc::Sender<u64>,
    admitted: mpsc::Sender<(u64, bool)>,
    handled: mpsc::Sender<(String, Vec<u8>)>,
    pause: Option<Pause>,
    released: AtomicBool,
    lookups: AtomicUsize,
    revoked: AtomicBool,
    revoked_checks: AtomicUsize,
    allow_anonymous: AtomicBool,
    /// Whether Returning `admit` binds an empty hello credential to `PRINCIPAL`.
    empty_returning: AtomicBool,
    /// When true, `accept_peer` rejects new sockets with `Ok(false)`.
    reject_accept: AtomicBool,
    /// Optional artificial latency inside `authorize` in milliseconds.
    authorize_delay_ms: AtomicU64,
    deny_echo: AtomicBool,
}

impl LiveHooks {
    fn pause(
        &self,
        (entered, release): &WorkGate,
        ctx: Arc<WorkContext>,
    ) -> Result<(), CallbackError> {
        entered.send(ctx).map_err(|_| CallbackError::Failed)?;
        release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| CallbackError::Failed)?;
        self.released.store(true, Ordering::Release);
        Ok(())
    }
}

impl HostCallbacks for Arc<LiveHooks> {
    fn lookup_key(
        &self,
        _: Arc<WorkContext>,
        _: KeyLookup,
    ) -> Result<Option<Vec<u8>>, CallbackError> {
        Err(CallbackError::Failed) // Only the peer-aware lookup can route Returning.
    }

    fn admit(
        &self,
        ctx: Arc<WorkContext>,
        channel: VerifiedChannel,
        credential: Vec<u8>,
    ) -> Result<Option<String>, CallbackError> {
        self.admitted
            .send((channel.peer_id, credential.is_empty()))
            .map_err(|_| CallbackError::Failed)?;
        if channel.mode == ChannelMode::Returning {
            if let Some(Pause::Admit(gate)) = &self.pause {
                self.pause(gate, ctx)?;
            }
        }
        let principal = match (channel.mode, credential.as_slice()) {
            (ChannelMode::Bootstrap, b"") if self.allow_anonymous.load(Ordering::Acquire) => {
                Some("anonymous")
            }
            (ChannelMode::Returning, b"") if self.empty_returning.load(Ordering::Acquire) => {
                Some(PRINCIPAL)
            }
            (ChannelMode::Returning, b"anonymous") => Some("anonymous"),
            (ChannelMode::Returning, b"loopback") => Some(PRINCIPAL),
            _ => None,
        };
        Ok(principal.map(str::to_owned))
    }

    fn binding_active(&self, _: VerifiedChannel) -> Result<bool, CallbackError> {
        if self.revoked.load(Ordering::Acquire) {
            self.revoked_checks.fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        }
        Ok(true)
    }

    fn handle(
        &self,
        ctx: Arc<WorkContext>,
        peer: BoundPeer,
        _: String,
        payload: Vec<u8>,
    ) -> Result<RpcReply, CallbackError> {
        if let Some(Pause::Handle(gate)) = &self.pause {
            self.pause(gate, ctx)?;
        }
        self.handled
            .send((peer.principal, payload.clone()))
            .map_err(|_| CallbackError::Failed)?;
        Ok(RpcReply::Payload { bytes: payload })
    }
}

impl HostPolicyCallbacks for Arc<LiveHooks> {
    fn accept_peer(&self, _: Arc<WorkContext>, peer: Arc<TcpPeer>) -> Result<bool, CallbackError> {
        self.accepted
            .send(peer)
            .map_err(|_| CallbackError::Failed)?;
        Ok(!self.reject_accept.load(Ordering::Acquire))
    }

    fn lookup_peer_key(
        &self,
        ctx: Arc<WorkContext>,
        _: Arc<TcpPeer>,
        lookup: KeyLookup,
    ) -> Result<Option<Vec<u8>>, CallbackError> {
        self.lookups.fetch_add(1, Ordering::Relaxed);
        if let Some(Pause::Lookup(gate)) = &self.pause {
            self.pause(gate, ctx)?;
        }
        Ok((lookup.scope == "fixture"
            && lookup.server_key_id == 5
            && lookup.handle == [1; 8]
            && lookup.epoch == 1)
            .then(|| LOOKUP_KEY.to_vec()))
    }

    fn authorize(
        &self,
        ctx: Arc<WorkContext>,
        peer: BoundPeer,
        method: String,
    ) -> Result<Admission, CallbackError> {
        let delay = self.authorize_delay_ms.load(Ordering::Acquire);
        if delay > 0 {
            thread::sleep(Duration::from_millis(delay));
        }
        let decision = match (peer.channel.mode, peer.principal.as_str(), method.as_str()) {
            (ChannelMode::Bootstrap, "anonymous", PUBLIC) => Admission::Allow,
            (ChannelMode::Returning, PRINCIPAL, ECHO) => {
                if self.deny_echo.load(Ordering::Acquire) {
                    Admission::Deny
                } else {
                    Admission::Allow
                }
            }
            (ChannelMode::Returning, PRINCIPAL, RETIRE) => Admission::Allow,
            (ChannelMode::Returning, PRINCIPAL, WITHDRAW) => match &self.pause {
                Some(Pause::Authorize { gate, withdraws }) => {
                    self.pause(gate, ctx)?;
                    if *withdraws {
                        Admission::Withdraw
                    } else {
                        Admission::Allow
                    }
                }
                _ => Admission::Deny,
            },
            _ => Admission::Deny,
        };
        Ok(decision)
    }

    fn on_peer_closed(&self, peer_id: u64) -> Result<(), CallbackError> {
        let _ = self.closed.send(peer_id);
        Ok(())
    }
}

struct Fixture {
    host: Arc<TcpHost>,
    pin: [u8; 32],
    hooks: Arc<LiveHooks>,
    accepted: mpsc::Receiver<Arc<TcpPeer>>,
    /// Closed peer IDs delivered by `on_peer_closed`.
    closed: mpsc::Receiver<u64>,
    admitted: mpsc::Receiver<(u64, bool)>,
    handled: mpsc::Receiver<(String, Vec<u8>)>,
}

impl Fixture {
    fn new(pause: Option<Pause>, terminal: Option<RequestHooks>) -> Self {
        Self::build(pause, terminal, true, TcpHostLimits::default(), 4)
    }

    /// Builds a host-policy fixture with explicit `TcpHostLimits` and connection ceiling.
    fn with_limits(
        pause: Option<Pause>,
        terminal: Option<RequestHooks>,
        limits: TcpHostLimits,
        max_connections: u32,
    ) -> Self {
        Self::build(pause, terminal, true, limits, max_connections)
    }

    /// Builds a fixture host using either live host policy or the legacy static listener.
    fn build(
        pause: Option<Pause>,
        terminal: Option<RequestHooks>,
        host_policy: bool,
        limits: TcpHostLimits,
        max_connections: u32,
    ) -> Self {
        let (accepted, peers) = mpsc::channel();
        let (closed, closed_rx) = mpsc::channel();
        let (admitted, admissions) = mpsc::channel();
        let (handled, dispatches) = mpsc::channel();
        let hooks = Arc::new(LiveHooks {
            accepted,
            closed,
            admitted,
            handled,
            pause,
            released: false.into(),
            lookups: 0.into(),
            revoked: false.into(),
            revoked_checks: 0.into(),
            allow_anonymous: true.into(),
            empty_returning: false.into(),
            reject_accept: false.into(),
            authorize_delay_ms: 0.into(),
            deny_echo: false.into(),
        });
        let (key, pin) = secure_channel::generate_server_key().unwrap();
        let mut cfg = host_config(key);
        cfg.max_connections = max_connections;
        let host = if host_policy {
            listen_tcp_with_host_policy(
                cfg,
                limits,
                Box::new(hooks.clone()),
                request_policy(terminal.is_some()),
                Box::new(terminal.unwrap_or_default()),
                Box::new(hooks.clone()),
            )
            .unwrap()
        } else {
            listen_tcp(cfg, Box::new(hooks.clone())).unwrap()
        };
        Self {
            host,
            pin,
            hooks,
            accepted: peers,
            closed: closed_rx,
            admitted: admissions,
            handled: dispatches,
        }
    }

    fn config(&self, mode: ChannelMode, credential: &[u8]) -> TcpClientConfig {
        let mut config = client_config(&self.host, self.pin, mode);
        config.credential = credential.to_vec();
        config.attempt_timeout_ms = 5000;
        config
    }

    fn peer(&self) -> Arc<TcpPeer> {
        self.accepted.recv_timeout(WAIT).expect("AcceptPeer entry")
    }

    fn connect(&self, mode: ChannelMode, credential: &[u8]) -> (Arc<TcpClient>, Arc<TcpPeer>) {
        let client = connect_tcp(self.config(mode, credential), Cancellation::new()).unwrap();
        let peer = self.peer();
        assert_eq!(
            self.admitted.recv_timeout(WAIT).unwrap(),
            (peer.peer_id(), credential.is_empty())
        );
        (client, peer)
    }
}

fn call(client: &TcpClient, method: &str, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
    client.call(method.into(), payload.to_vec(), 1500, Cancellation::new())
}

fn assert_denied(result: Result<Vec<u8>, TransportError>) {
    assert!(
        matches!(result, Err(TransportError::RemoteRpc { code, .. }) if code == ErrorCode::PermissionDenied.as_i32()),
        "expected PermissionDenied, got {result:?}"
    );
}

fn assert_join_pending(peer: &TcpPeer) {
    let result = peer.wait_closed(20);
    assert!(
        matches!(result, Err(TransportError::ShutdownIncomplete)),
        "expected pending peer join, got {result:?}"
    );
}

fn assert_no_ready(case: &str, result: Result<Arc<TcpClient>, TransportError>) {
    // The host can abort the carrier rather than deliver a handshake error.
    let error = result
        .err()
        .unwrap_or_else(|| panic!("{case}: received Ready"));
    assert!(
        matches!(
            error,
            TransportError::Authentication | TransportError::Closed | TransportError::Unavailable
        ),
        "{case}: expected pre-Ready rejection, got {error:?}"
    );
}

#[test]
fn accept_reports_os_peer_before_any_handshake_bytes() {
    let f = Fixture::new(None, None);
    let socket = TcpStream::connect(f.host.local_address()).unwrap();
    let peer = f.peer(); // The socket has sent nothing, not even a Noise header.
    assert_eq!(
        peer.remote_address(),
        socket.local_addr().unwrap().to_string()
    );
    assert!(f.host.peer_ids().is_empty());
    peer.cancel();
    peer.wait_closed(JOIN_MS).unwrap();
    assert_eq!(f.hooks.lookups.load(Ordering::Relaxed), 0);
    assert!(f.admitted.try_recv().is_err());
    f.host.close(JOIN_MS).unwrap();
}

#[test]
fn encrypted_empty_bootstrap_hello_binds_explicit_anonymous_only() {
    let f = Fixture::new(None, None);
    let (client, peer) = f.connect(ChannelMode::Bootstrap, b"");
    assert_denied(call(&client, ECHO, b"protected"));
    assert_eq!(call(&client, PUBLIC, b"public").unwrap(), b"public");
    client.close().unwrap();
    peer.wait_closed(JOIN_MS).unwrap();

    f.hooks.allow_anonymous.store(false, Ordering::Release);
    assert_no_ready(
        "Admit declined empty Bootstrap hello",
        connect_tcp(f.config(ChannelMode::Bootstrap, b""), Cancellation::new()),
    );
    let declined = f.peer();
    declined.wait_closed(JOIN_MS).unwrap();
    assert_eq!(f.admitted.try_recv().unwrap(), (declined.peer_id(), true));
    assert_eq!(
        f.handled.try_iter().collect::<Vec<_>>(),
        [("anonymous".into(), b"public".to_vec())]
    );
    f.host.close(JOIN_MS).unwrap();
}

#[test]
fn returning_requires_exact_active_route_and_explicit_nonanonymous_principal() {
    let f = Fixture::new(None, None);
    let (client, active) = f.connect(ChannelMode::Returning, b"loopback");
    assert_eq!(call(&client, ECHO, b"active").unwrap(), b"active");
    client.close().unwrap();
    active.wait_closed(JOIN_MS).unwrap();

    let mut wrong_epoch = f.config(ChannelMode::Returning, b"loopback");
    wrong_epoch.epoch += 1;
    for (case, config, reaches_admit, revoked) in [
        ("wrong epoch", wrong_epoch, false, false),
        (
            "empty hello",
            f.config(ChannelMode::Returning, b""),
            true,
            false,
        ),
        (
            "anonymous return",
            f.config(ChannelMode::Returning, b"anonymous"),
            true,
            false,
        ),
        (
            "revoked",
            f.config(ChannelMode::Returning, b"loopback"),
            false,
            true,
        ),
    ] {
        f.hooks.revoked.store(revoked, Ordering::Release);
        let empty = config.credential.is_empty();
        assert_no_ready(case, connect_tcp(config, Cancellation::new()));
        let peer = f.peer();
        peer.wait_closed(JOIN_MS).unwrap();
        assert!(f.host.peer_ids().is_empty(), "{case}: peer became live");
        if reaches_admit {
            assert_eq!(
                f.admitted.try_recv().unwrap(),
                (peer.peer_id(), empty),
                "{case}"
            );
        }
        assert!(f.admitted.try_recv().is_err(), "{case}: unexpected Admit");
    }
    assert!(f.hooks.revoked_checks.load(Ordering::Relaxed) > 0);
    f.host.close(JOIN_MS).unwrap();
}

/// Verifies the same empty hello credential produces Bootstrap-only access,
/// active Returning access, pre-Ready denial for a revoked device, and explicit
/// rejection when host policy requires a credential.
#[test]
fn same_empty_hello_yields_bootstrap_returning_and_revoked_outcomes() {
    let f = Fixture::new(None, None);
    f.hooks.empty_returning.store(true, Ordering::Release);

    // Bootstrap: empty hello admitted as anonymous gets enrollment method only.
    let (bootstrap, bootstrap_peer) = f.connect(ChannelMode::Bootstrap, b"");
    assert_eq!(call(&bootstrap, PUBLIC, b"enroll").unwrap(), b"enroll");
    assert_denied(call(&bootstrap, ECHO, b"account"));
    bootstrap.close().unwrap();
    bootstrap_peer.wait_closed(JOIN_MS).unwrap();

    // Returning active: same empty hello binds the verified device's principal.
    let (returning, returning_peer) = f.connect(ChannelMode::Returning, b"");
    assert_eq!(call(&returning, ECHO, b"active").unwrap(), b"active");
    assert_denied(call(&returning, PUBLIC, b"enroll"));
    assert!(f.hooks.lookups.load(Ordering::Relaxed) > 0);
    returning.close().unwrap();
    returning_peer.wait_closed(JOIN_MS).unwrap();

    // Returning revoked: denied before Ready and before Admit.
    f.hooks.revoked.store(true, Ordering::Release);
    assert_no_ready(
        "revoked empty hello",
        connect_tcp(f.config(ChannelMode::Returning, b""), Cancellation::new()),
    );
    let revoked_peer = f.peer();
    revoked_peer.wait_closed(JOIN_MS).unwrap();
    assert!(f.host.peer_ids().is_empty());
    assert!(f.admitted.try_recv().is_err());
    assert!(f.hooks.revoked_checks.load(Ordering::Relaxed) > 0);
    f.hooks.revoked.store(false, Ordering::Release);

    // Host requiring a credential: empty hello reaches Admit and is rejected in both modes.
    f.hooks.allow_anonymous.store(false, Ordering::Release);
    f.hooks.empty_returning.store(false, Ordering::Release);
    for (case, mode) in [
        ("credential-required bootstrap", ChannelMode::Bootstrap),
        ("credential-required returning", ChannelMode::Returning),
    ] {
        assert_no_ready(case, connect_tcp(f.config(mode, b""), Cancellation::new()));
        let rejected = f.peer();
        rejected.wait_closed(JOIN_MS).unwrap();
        assert_eq!(
            f.admitted.try_recv().unwrap(),
            (rejected.peer_id(), true),
            "{case}"
        );
        assert!(f.host.peer_ids().is_empty(), "{case}: peer became live");
    }

    // Confirm a nonempty Returning credential is still admitted by the same host.
    let (cred_client, cred_peer) = f.connect(ChannelMode::Returning, b"loopback");
    assert_eq!(call(&cred_client, ECHO, b"loopback").unwrap(), b"loopback");
    cred_client.close().unwrap();
    cred_peer.wait_closed(JOIN_MS).unwrap();

    assert_eq!(
        f.handled.try_iter().collect::<Vec<_>>(),
        [
            ("anonymous".into(), b"enroll".to_vec()),
            (PRINCIPAL.into(), b"active".to_vec()),
            (PRINCIPAL.into(), b"loopback".to_vec()),
        ]
    );
    f.host.close(JOIN_MS).unwrap();
}

/// Verifies the legacy static listener still rejects empty hellos before Admit.
#[test]
fn legacy_listener_keeps_rejecting_empty_hello_before_admit() {
    let f = Fixture::build(None, None, false, TcpHostLimits::default(), 4);
    assert_no_ready(
        "legacy empty bootstrap hello",
        connect_tcp(f.config(ChannelMode::Bootstrap, b""), Cancellation::new()),
    );
    f.host.close(JOIN_MS).unwrap();
    assert!(f.admitted.try_recv().is_err());
}

/// Verifies live `authorize` honors `TcpHostLimits::authorize_timeout_ms` beyond 25 ms
/// and still fails closed when the configured budget is exceeded.
#[test]
fn live_authorize_honors_configured_timeout_beyond_25ms() {
    let generous = Fixture::with_limits(
        None,
        None,
        TcpHostLimits {
            authorize_timeout_ms: 500,
            ..TcpHostLimits::default()
        },
        4,
    );
    generous
        .hooks
        .authorize_delay_ms
        .store(60, Ordering::Release);
    let (client, peer) = generous.connect(ChannelMode::Returning, b"loopback");
    assert_eq!(call(&client, ECHO, b"slow-auth").unwrap(), b"slow-auth");
    client.close().unwrap();
    peer.wait_closed(JOIN_MS).unwrap();
    generous.host.close(JOIN_MS).unwrap();

    let strict = Fixture::with_limits(
        None,
        None,
        TcpHostLimits {
            authorize_timeout_ms: 25,
            ..TcpHostLimits::default()
        },
        4,
    );
    strict.hooks.authorize_delay_ms.store(80, Ordering::Release);
    let (client, peer) = strict.connect(ChannelMode::Returning, b"loopback");
    assert_denied(call(&client, ECHO, b"too-slow"));
    client.close().unwrap();
    peer.wait_closed(JOIN_MS).unwrap();
    strict.host.close(JOIN_MS).unwrap();
}

/// Verifies high connection limits are accepted, invalid `TcpHostLimits` are rejected
/// fail-fast, and 16 blocked `admit` calls do not starve `accept_peer` for new sockets.
#[test]
fn accept_peer_not_starved_by_blocked_admit_and_high_connection_limit() {
    // Reject out-of-range limits before binding any socket.
    for (max_connections, bad_limits) in [
        (100_001, TcpHostLimits::default()),
        (
            4,
            TcpHostLimits {
                max_callbacks: 15,
                ..TcpHostLimits::default()
            },
        ),
        (
            4,
            TcpHostLimits {
                authorize_timeout_ms: 5001,
                ..TcpHostLimits::default()
            },
        ),
        (
            4,
            TcpHostLimits {
                terminal_read_timeout_ms: 1001,
                ..TcpHostLimits::default()
            },
        ),
        (
            4,
            TcpHostLimits {
                terminal_read_timeout_ms: 500,
                idle_freshness_ms: 499,
                ..TcpHostLimits::default()
            },
        ),
        (
            4,
            TcpHostLimits {
                default_rpc_timeout_ms: 5000,
                max_rpc_timeout_ms: 4000,
                ..TcpHostLimits::default()
            },
        ),
    ] {
        let (key, _) = secure_channel::generate_server_key().unwrap();
        let mut cfg = host_config(key);
        cfg.max_connections = max_connections;
        let (tx, _) = mpsc::channel();
        let (ctx, _) = mpsc::channel();
        let (atx, _) = mpsc::channel();
        let (htx, _) = mpsc::channel();
        let hooks = Arc::new(LiveHooks {
            accepted: tx,
            closed: ctx,
            admitted: atx,
            handled: htx,
            pause: None,
            released: false.into(),
            lookups: 0.into(),
            revoked: false.into(),
            revoked_checks: 0.into(),
            allow_anonymous: true.into(),
            empty_returning: false.into(),
            reject_accept: false.into(),
            authorize_delay_ms: 0.into(),
            deny_echo: false.into(),
        });
        let res = listen_tcp_with_host_policy(
            cfg,
            bad_limits,
            Box::new(hooks.clone()),
            request_policy(false),
            Box::new(RequestHooks::default()),
            Box::new(hooks),
        );
        assert!(matches!(res, Err(TransportError::InvalidArgument)));
    }

    // Saturate 16 concurrent Returning `admit` calls and prove a 17th socket still enters `accept_peer`.
    thread::scope(|scope| {
        let (started, entered) = mpsc::channel();
        let (release, waiting) = mpsc::channel();
        let f = Fixture::with_limits(
            Some(Pause::Admit((started, Mutex::new(waiting)))),
            None,
            TcpHostLimits {
                max_callbacks: 32,
                ..TcpHostLimits::default()
            },
            4096,
        );
        let mut dials = Vec::new();
        for _ in 0..16 {
            let cfg = f.config(ChannelMode::Returning, b"loopback");
            dials.push(scope.spawn(move || connect_tcp(cfg, Cancellation::new())));
        }
        let mut peers = Vec::new();
        for _ in 0..16 {
            peers.push(f.peer());
            entered.recv_timeout(WAIT).expect("blocked Admit entry");
        }
        // A 17th TCP socket must immediately reach `accept_peer` without waiting on `admit`.
        let extra = TcpStream::connect(f.host.local_address()).unwrap();
        let extra_peer = f.peer();
        assert_eq!(
            extra_peer.remote_address(),
            extra.local_addr().unwrap().to_string()
        );
        extra_peer.cancel();
        for peer in &peers {
            peer.cancel();
        }
        for _ in 0..16 {
            let _ = release.send(());
        }
        for dial in dials {
            let _ = dial.join().unwrap();
        }
        extra_peer.wait_closed(JOIN_MS).unwrap();
        f.host.close(JOIN_MS).unwrap();
    });
}

/// Verifies `TcpHost::try_notify` delivers notifications without `blocking()`, reports
/// `ResourceExhausted` under backpressure, and `Closed` after disconnect.
#[test]
fn try_notify_delivers_nonblocking_and_rejects_when_closed() {
    let f = Fixture::with_limits(
        None,
        None,
        TcpHostLimits {
            writer_capacity: 1,
            ..TcpHostLimits::default()
        },
        4,
    );
    let (client, peer) = f.connect(ChannelMode::Returning, b"loopback");
    let peer_id = peer.peer_id();
    // The client can receive Ready before the listener publishes the notification target.
    let deadline = Instant::now() + WAIT;
    while !f.host.peer_ids().contains(&peer_id) {
        assert!(
            Instant::now() < deadline,
            "host did not publish peer {peer_id}"
        );
        thread::sleep(Duration::from_millis(5));
    }
    loop {
        match f.host.try_notify(peer_id, b"push-1".to_vec()) {
            Ok(()) => break,
            Err(TransportError::ResourceExhausted) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(err) => panic!("could not enqueue first notification for peer {peer_id}: {err:?}"),
        }
    }
    let note = client.next_notification(1500, Cancellation::new()).unwrap();
    assert_eq!(note.payload.as_deref(), Some(b"push-1".as_slice()));

    // Stop reading from the client and push until the nonblocking path reports
    // backpressure. The runtime unit test checks writer capacity in isolation.
    let chunk = vec![0x5a; 32 * 1024];
    let mut exhausted = false;
    for _ in 0..512 {
        match f.host.try_notify(peer_id, chunk.clone()) {
            Ok(()) => {}
            Err(TransportError::ResourceExhausted) => {
                exhausted = true;
                break;
            }
            Err(other) => panic!("unexpected try_notify error under backpressure: {other:?}"),
        }
    }
    assert!(
        exhausted,
        "expected try_notify to return ResourceExhausted when writer queue fills"
    );

    f.host.disconnect(peer_id, JOIN_MS).unwrap();
    assert!(matches!(
        f.host.try_notify(peer_id, b"after-close".to_vec()),
        Err(TransportError::Closed)
    ));
    client.close().unwrap();
    f.host.close(JOIN_MS).unwrap();
}

/// Verifies `on_peer_closed` never runs for sockets rejected by `accept_peer` and runs
/// exactly once for every accepted peer before `wait_closed` returns `Ok(())`.
#[test]
fn on_peer_closed_fires_only_for_accepted_peers_before_wait_closed() {
    let f = Fixture::new(None, None);

    // Rejected by `accept_peer` -> `on_peer_closed` must not fire.
    f.hooks.reject_accept.store(true, Ordering::Release);
    assert_no_ready(
        "rejected accept",
        connect_tcp(f.config(ChannelMode::Bootstrap, b""), Cancellation::new()),
    );
    let rejected = f.peer();
    rejected.wait_closed(JOIN_MS).unwrap();
    assert!(f.closed.try_recv().is_err());

    // Accepted peer that fails before Ready -> `on_peer_closed` fires before `wait_closed`.
    f.hooks.reject_accept.store(false, Ordering::Release);
    f.hooks.allow_anonymous.store(false, Ordering::Release);
    assert_no_ready(
        "declined admit",
        connect_tcp(f.config(ChannelMode::Bootstrap, b""), Cancellation::new()),
    );
    let failed_ready = f.peer();
    failed_ready.wait_closed(JOIN_MS).unwrap();
    assert_eq!(
        f.admitted.try_recv().unwrap(),
        (failed_ready.peer_id(), true)
    );
    assert_eq!(f.closed.try_recv().unwrap(), failed_ready.peer_id());
    assert!(f.closed.try_recv().is_err());

    // Accepted Ready peer -> `on_peer_closed` fires before `wait_closed`.
    let (client, active) = f.connect(ChannelMode::Returning, b"loopback");
    client.close().unwrap();
    active.wait_closed(JOIN_MS).unwrap();
    assert_eq!(f.closed.try_recv().unwrap(), active.peer_id());
    assert!(f.closed.try_recv().is_err());
    f.host.close(JOIN_MS).unwrap();
}

/// Verifies `TerminalDecision::Error` returns an exact registered RPC error without
/// calling `handle`, and `TcpHostLimits` raises `ObserveTerminal` and `idle_freshness` bounds.
#[test]
fn terminal_error_decision_and_configurable_observation_bounds() {
    struct CustomTerminal {
        observe_delay_ms: AtomicU64,
        revoked: AtomicBool,
    }
    impl RequestPolicyCallbacks for Arc<CustomTerminal> {
        fn request_cap(
            &self,
            _: Arc<WorkContext>,
            _: BoundPeer,
            _: String,
            _: Vec<u8>,
        ) -> Result<Option<u32>, CallbackError> {
            Ok(None)
        }
        fn prepare_terminal(
            &self,
            _: Arc<WorkContext>,
            _: BoundPeer,
            _: String,
            payload: Vec<u8>,
        ) -> Result<TerminalDecision, CallbackError> {
            if payload == b"bad-arg" {
                return Ok(TerminalDecision::Error {
                    code: ErrorCode::InvalidArgument.as_i32(),
                    message: "invalid terminal input".into(),
                });
            }
            Ok(TerminalDecision::Retire {
                expected_revision: 7,
                operation: b"op".to_vec(),
            })
        }
        fn observe_terminal(
            &self,
            _: Arc<WorkContext>,
            _: VerifiedChannel,
            _: Option<TerminalClaim>,
        ) -> Result<TerminalEvidence, CallbackError> {
            let delay = self.observe_delay_ms.load(Ordering::Acquire);
            if delay > 0 {
                thread::sleep(Duration::from_millis(delay));
            }
            if self.revoked.load(Ordering::Acquire) {
                return Ok(TerminalEvidence::HardDenied);
            }
            Ok(TerminalEvidence::Active { revision: 7 })
        }
        fn commit_terminal(
            &self,
            _: Arc<WorkContext>,
            _: VerifiedChannel,
            _: TerminalClaim,
        ) -> Result<(), CallbackError> {
            Ok(())
        }
    }

    let term = Arc::new(CustomTerminal {
        observe_delay_ms: 0.into(),
        revoked: false.into(),
    });
    let (accepted, peers) = mpsc::channel();
    let (closed, _closed_rx) = mpsc::channel();
    let (admitted, _admitted_rx) = mpsc::channel();
    let (handled, dispatches) = mpsc::channel();
    let hooks = Arc::new(LiveHooks {
        accepted,
        closed,
        admitted,
        handled,
        pause: None,
        released: false.into(),
        lookups: 0.into(),
        revoked: false.into(),
        revoked_checks: 0.into(),
        allow_anonymous: true.into(),
        empty_returning: false.into(),
        reject_accept: false.into(),
        authorize_delay_ms: 0.into(),
        deny_echo: false.into(),
    });
    let (key, pin) = secure_channel::generate_server_key().unwrap();
    let host = listen_tcp_with_host_policy(
        host_config(key),
        TcpHostLimits {
            terminal_read_timeout_ms: 500,
            idle_freshness_ms: 1000,
            ..TcpHostLimits::default()
        },
        Box::new(hooks.clone()),
        request_policy(true),
        Box::new(term.clone()),
        Box::new(hooks),
    )
    .unwrap();
    // A 300 ms ObserveTerminal read exceeds legacy 250 ms but succeeds under 500 ms.
    term.observe_delay_ms.store(300, Ordering::Release);
    let mut cfg = client_config(&host, pin, ChannelMode::Returning);
    cfg.credential = b"loopback".to_vec();
    cfg.attempt_timeout_ms = 5000;
    let client = connect_tcp(cfg, Cancellation::new()).unwrap();
    let peer = peers.recv_timeout(WAIT).unwrap();

    // TerminalDecision::Error returns InvalidArgument without invoking Handle.
    let err = call(&client, RETIRE, b"bad-arg").unwrap_err();
    assert!(
        matches!(err, TransportError::RemoteRpc { code, ref message, .. } if code == ErrorCode::InvalidArgument.as_i32() && message == "invalid terminal input"),
        "expected InvalidArgument from TerminalDecision::Error, got {err:?}"
    );
    assert!(dispatches.try_recv().is_err());

    // Revoking closes the idle peer promptly within idle_freshness_ms.
    term.observe_delay_ms.store(0, Ordering::Release);
    term.revoked.store(true, Ordering::Release);
    peer.wait_closed(JOIN_MS).unwrap();
    client.close().unwrap();
    host.close(JOIN_MS).unwrap();
}

/// Verifies `WorkContext::observe_cancel` fires on client cancellation, returns `None`
/// when already cancelled, and unregisters cleanly on normal completion.
#[test]
fn work_context_observe_cancel_propagates_client_and_peer_cancel() {
    struct NotifyCancel(mpsc::Sender<()>);
    impl CancelObserver for NotifyCancel {
        fn on_cancel(&self) -> Result<(), CallbackError> {
            let _ = self.0.send(());
            Ok(())
        }
    }

    thread::scope(|scope| {
        let (started, entered) = mpsc::channel();
        let (release, waiting) = mpsc::channel();
        let f = Fixture::new(Some(Pause::Handle((started, Mutex::new(waiting)))), None);
        let (client, peer) = f.connect(ChannelMode::Returning, b"loopback");

        let rpc_cancel = Cancellation::new();
        let caller = client.clone();
        let cancel_handle = rpc_cancel.clone();
        let call_thread =
            scope.spawn(move || caller.call(ECHO.into(), b"wait".to_vec(), 5000, cancel_handle));
        let ctx = entered.recv_timeout(WAIT).expect("Handle entry");

        let (fired_tx, fired_rx) = mpsc::channel();
        let reg = ctx
            .observe_cancel(Box::new(NotifyCancel(fired_tx)))
            .expect("live context must accept CancelObserver");

        // Cancelling a separate registration before cancel must not fire.
        let (noop_tx, noop_rx) = mpsc::channel();
        let noop_reg = ctx
            .observe_cancel(Box::new(NotifyCancel(noop_tx)))
            .expect("second observer");
        noop_reg.cancel();

        rpc_cancel.cancel();
        fired_rx
            .recv_timeout(WAIT)
            .expect("CancelObserver must fire promptly on client cancel");
        assert!(noop_rx.try_recv().is_err());
        assert!(ctx.is_cancelled());
        // Already-cancelled WorkContext returns None without storing or invoking the observer.
        let (late_tx, late_rx) = mpsc::channel();
        assert!(ctx
            .observe_cancel(Box::new(NotifyCancel(late_tx)))
            .is_none());
        assert!(late_rx.try_recv().is_err());

        drop(reg);
        release.send(()).unwrap();
        let _ = call_thread.join().unwrap();
        client.close().unwrap();
        peer.wait_closed(JOIN_MS).unwrap();
        f.host.close(JOIN_MS).unwrap();
    });
}

fn cancel_before_ready(pause: impl FnOnce(WorkGate) -> Pause, reaches_admit: bool) {
    thread::scope(|scope| {
        let (started, entered) = mpsc::channel();
        let (release, waiting) = mpsc::channel();
        let f = Fixture::new(Some(pause((started, Mutex::new(waiting)))), None);
        let (sibling, sibling_peer) = f.connect(ChannelMode::Bootstrap, b"");
        let config = f.config(ChannelMode::Returning, b"loopback");
        let (done, result) = mpsc::channel();
        let dial =
            scope.spawn(move || done.send(connect_tcp(config, Cancellation::new())).unwrap());
        let peer = f.peer();
        let ctx = entered
            .recv_timeout(WAIT)
            .expect("blocked establishment callback");
        assert_eq!(
            call(&sibling, PUBLIC, b"while blocked").unwrap(),
            b"while blocked"
        );
        assert_eq!(f.host.peer_ids(), [sibling_peer.peer_id()]);
        assert!(!ctx.is_cancelled());
        assert!(matches!(result.try_recv(), Err(mpsc::TryRecvError::Empty)));

        peer.cancel();
        assert!(ctx.is_cancelled());
        assert_join_pending(&peer);
        let rejected = result
            .recv_timeout(Duration::from_secs(1))
            .expect("cancel must close the socket before callback release");
        assert_no_ready("cancelled dial", rejected);
        dial.join().unwrap();
        assert!(
            ctx.remaining_millis() > 0,
            "dial must fail before the establishment deadline"
        );
        assert!(!f.hooks.released.load(Ordering::Acquire));
        release.send(()).unwrap(); // Return a valid key/principal too late to send Ready.
        peer.wait_closed(JOIN_MS).unwrap();
        assert!(f.hooks.released.load(Ordering::Acquire));
        if reaches_admit {
            assert_eq!(f.admitted.try_recv().unwrap(), (peer.peer_id(), false));
        }
        assert!(
            f.admitted.try_recv().is_err(),
            "unexpected Admit for a cancelled attempt"
        );
        assert_eq!(f.host.peer_ids(), [sibling_peer.peer_id()]);
        assert_eq!(call(&sibling, PUBLIC, b"sibling").unwrap(), b"sibling");
        sibling.close().unwrap();
        f.host.close(JOIN_MS).unwrap();
    });
}

#[test]
fn cancel_and_join_before_ready_during_peer_lookup() {
    cancel_before_ready(Pause::Lookup, false);
}

#[test]
fn cancel_and_join_before_ready_during_admit() {
    cancel_before_ready(Pause::Admit, true);
}

#[test]
fn live_deny_changes_the_same_method_without_closing_the_peer() {
    let f = Fixture::new(None, None);
    let (client, peer) = f.connect(ChannelMode::Returning, b"loopback");
    assert_eq!(call(&client, ECHO, b"first").unwrap(), b"first");
    f.hooks.deny_echo.store(true, Ordering::Release);
    assert_denied(call(&client, ECHO, b"denied"));
    f.hooks.deny_echo.store(false, Ordering::Release);
    assert_eq!(call(&client, ECHO, b"last").unwrap(), b"last");
    client.close().unwrap();
    peer.wait_closed(JOIN_MS).unwrap();
    assert_eq!(
        f.handled
            .try_iter()
            .map(|(_, payload)| payload)
            .collect::<Vec<_>>(),
        [b"first".to_vec(), b"last".to_vec()]
    );
    f.host.close(JOIN_MS).unwrap();
}

fn late_authorize(withdraws: bool) {
    thread::scope(|scope| {
        let (started, entered) = mpsc::channel();
        let (release, waiting) = mpsc::channel();
        let f = Fixture::new(
            Some(Pause::Authorize {
                gate: (started, Mutex::new(waiting)),
                withdraws,
            }),
            None,
        );
        let (client, peer) = f.connect(ChannelMode::Returning, b"loopback");
        let (sibling, _) = f.connect(ChannelMode::Returning, b"loopback");
        let caller = client.clone();
        let pending = scope.spawn(move || call(&caller, WITHDRAW, b"late"));
        let ctx = entered.recv_timeout(WAIT).expect("Authorize entry");
        assert_denied(pending.join().unwrap());
        assert!(ctx.is_cancelled());
        assert_denied(call(&client, ECHO, b"unresolved"));
        assert!(
            f.handled.try_recv().is_err(),
            "dispatched around unresolved policy"
        );
        assert_eq!(
            call(&sibling, ECHO, b"sibling while blocked").unwrap(),
            b"sibling while blocked"
        );

        release.send(()).unwrap();
        if withdraws {
            peer.wait_closed(JOIN_MS)
                .expect("late Withdraw must close the peer without an external cancel");
            assert!(matches!(
                call(&client, ECHO, b"after withdrawal"),
                Err(TransportError::Closed | TransportError::Unavailable)
            ));
        } else {
            // The result and worker exit can race the next request. Only retry
            // PermissionDenied until the still-live peer admits a fresh call.
            let deadline = Instant::now() + WAIT;
            loop {
                match call(&client, ECHO, b"fresh") {
                    Ok(payload) => {
                        assert_eq!(payload, b"fresh");
                        break;
                    }
                    Err(TransportError::RemoteRpc { code, .. })
                        if code == ErrorCode::PermissionDenied.as_i32()
                            && Instant::now() < deadline => {}
                    result => {
                        panic!("peer did not admit a fresh call after late Allow: {result:?}")
                    }
                }
            }
        }
        assert_eq!(
            call(&sibling, ECHO, b"sibling after release").unwrap(),
            b"sibling after release"
        );
        client.close().unwrap();
        sibling.close().unwrap();
        peer.wait_closed(JOIN_MS).unwrap();
        f.host.close(JOIN_MS).unwrap();
        let mut expected = vec![b"sibling while blocked".to_vec()];
        if !withdraws {
            expected.push(b"fresh".to_vec());
        }
        expected.push(b"sibling after release".to_vec());
        assert_eq!(
            f.handled
                .try_iter()
                .map(|(_, payload)| payload)
                .collect::<Vec<_>>(),
            expected
        );
    });
}

#[test]
fn delayed_withdrawal_is_sticky_and_only_closes_its_own_peer() {
    late_authorize(true);
}

#[test]
fn delayed_allow_does_not_resurrect_the_timed_out_request() {
    late_authorize(false);
}

#[test]
fn waiting_for_terminal_origin_does_not_cancel_its_receipt() {
    thread::scope(|scope| {
        let (started, entered) = mpsc::channel();
        let (release, waiting) = mpsc::channel();
        let hooks = RequestHooks {
            blocked_commit: Some((started, Mutex::new(waiting))),
            ..Default::default()
        };
        let committed = hooks.committed.clone();
        let f = Fixture::new(None, Some(hooks));
        let (client, origin) = f.connect(ChannelMode::Returning, b"loopback");
        let (sibling, _) = f.connect(ChannelMode::Returning, b"loopback");
        let caller = client.clone();
        let receipt = scope.spawn(move || call(&caller, RETIRE, b"yes"));
        let ctx = entered.recv_timeout(WAIT).expect("terminal commit entry");
        assert_join_pending(&origin);
        assert!(
            !ctx.is_cancelled(),
            "waiting must not cancel the terminal commit"
        );
        assert!(committed.lock().unwrap().is_empty());
        release.send(()).unwrap();
        origin.wait_closed(JOIN_MS).unwrap();
        assert_eq!(receipt.join().unwrap().unwrap(), b"direct");
        let records = committed.lock().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].0, origin.peer_id());
        drop(records);
        assert_eq!(call(&sibling, ECHO, b"sibling").unwrap(), b"sibling");
        client.close().unwrap();
        sibling.close().unwrap();
        f.host.close(JOIN_MS).unwrap();
    });
}

#[test]
fn work_context_observe_cancel_fires_on_commit_gate_revocation() {
    struct Notify(Mutex<Option<mpsc::Sender<()>>>);
    impl CancelObserver for Notify {
        fn on_cancel(&self) -> Result<(), CallbackError> {
            if let Some(tx) = self.0.lock().unwrap().take() {
                let _ = tx.send(());
            }
            Ok(())
        }
    }

    thread::scope(|scope| {
        let (started, entered) = mpsc::channel();
        let (release, waiting) = mpsc::channel();
        let hooks = RequestHooks {
            blocked_commit: Some((started, Mutex::new(waiting))),
            ..Default::default()
        };
        let revoked_peer = hooks.revoked_peer.clone();
        let f = Fixture::with_limits(
            None,
            Some(hooks),
            TcpHostLimits {
                terminal_read_timeout_ms: 150,
                idle_freshness_ms: 150,
                ..TcpHostLimits::default()
            },
            4,
        );
        let (client, origin) = f.connect(ChannelMode::Returning, b"loopback");
        let caller = client.clone();
        let receipt = scope.spawn(move || call(&caller, RETIRE, b"yes"));
        let ctx = entered.recv_timeout(WAIT).expect("terminal commit entry");
        let (tx, rx) = mpsc::channel();
        let reg = ctx
            .observe_cancel(Box::new(Notify(Mutex::new(Some(tx)))))
            .expect("live commit context must accept observer");
        assert!(!ctx.is_cancelled());

        // Revoking authority aborts the coordinator's commit_gate before cutoff;
        // observe_cancel must fire promptly to match is_cancelled().
        revoked_peer.store(origin.peer_id(), Ordering::Release);
        rx.recv_timeout(WAIT)
            .expect("commit gate revocation must trigger observe_cancel");
        assert!(ctx.is_cancelled());
        reg.cancel();

        release.send(()).unwrap();
        let _ = receipt.join().unwrap();
        origin.wait_closed(JOIN_MS).unwrap();
        client.close().unwrap();
        f.host.close(JOIN_MS).unwrap();
    });
}
