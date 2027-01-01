use std::{
    collections::HashMap,
    net::SocketAddr,
    panic::AssertUnwindSafe,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

use futures_util::{future::BoxFuture, FutureExt};
use syntra_core::{secure_channel as channel, ErrorCode};
use syntra_net::{
    pump::{self, RecordReader, RecordWriter},
    tcp,
};
use syntra_runtime::{
    elapsed::{ElapsedClock, ElapsedDeadline},
    host::{terminal, HandlerFut},
    AuthError, Authenticator, CancelToken, ConnectionConfig, ExecutionLease, Handler,
    HandlerOutcome, Host, Principal, RequestContext, ShutdownPhase,
};
use tokio::{
    io::AsyncReadExt,
    runtime::{Builder, Handle, Runtime},
    sync::{watch, Semaphore},
    task::{JoinHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;

use super::request_policy::{
    ForeignAuthority, RequestPolicy, RequestPolicyCallbacks, TcpRequestPolicy, TerminalDecision,
    CLASSIFIER_WAIT,
};
use super::{
    blocking, bounded_wait, elapsed_wait, executor_handle, secret, CallbackError, Cancellation,
    ChannelMode, TransportError, CLOSE_GRACE,
};

/// One pin/scope per listener. A dual-mode listener explicitly enables both modes.
#[derive(uniffi::Record)]
pub struct TcpHostConfig {
    pub address: String,
    pub modes: Vec<ChannelMode>,
    pub scope: String,
    pub server_key_id: u32,
    pub server_private_key: Vec<u8>,
    pub max_connections: u32,
    /// One total budget (milliseconds) from socket acceptance through Ready, at most 5000.
    pub attempt_timeout_ms: u32,
    /// Immutable policy for listeners without live host policy: up to 256 exact
    /// rules; no match (including an empty table) denies.
    pub method_rules: Vec<MethodRule>,
}

/// Explicit capacity and timeout bounds for a host-policy TCP listener.
/// Zero selects the documented default for each field.
#[derive(Clone, Copy, Default, uniffi::Record)]
pub struct TcpHostLimits {
    /// Max concurrent foreign admission, authorization, and RPC callbacks (16..=1024; 0 uses 64).
    pub max_callbacks: u32,
    /// Max concurrent RPCs per connection (16..=1024; 0 uses 32).
    pub max_concurrent_rpcs: u32,
    /// Default RPC deadline when wire timeout is 0 (1..=120_000 ms; 0 uses 30_000).
    pub default_rpc_timeout_ms: u32,
    /// Maximum RPC deadline clamp (1..=120_000 ms; 0 uses 120_000; must be >= default).
    pub max_rpc_timeout_ms: u32,
    /// Outbound frame queue depth per connection (1..=1024; 0 uses 256).
    pub writer_capacity: u32,
    /// Per-RPC live authorization wait cap (1..=5000 ms; 0 uses 250).
    pub authorize_timeout_ms: u32,
    /// Terminal authority observation timeout (100..=1000 ms; 0 uses 250).
    pub terminal_read_timeout_ms: u32,
    /// Idle freshness window for Returning checks (terminal_read_timeout_ms..=30_000 ms; 0 uses terminal_read_timeout_ms).
    pub idle_freshness_ms: u32,
}

struct ResolvedHostLimits {
    max_callbacks: usize,
    runtime: ConnectionConfig,
    authorize_timeout: Duration,
    terminal_read_timeout: Duration,
    idle_freshness: Option<Duration>,
    binding_interval: Duration,
    binding_read_timeout: Duration,
}

impl TcpHostLimits {
    fn resolve(self) -> Result<ResolvedHostLimits, TransportError> {
        let max_callbacks = match self.max_callbacks {
            0 => 64,
            v @ 16..=1024 => v as usize,
            _ => return Err(TransportError::InvalidArgument),
        };
        let max_outstanding = match self.max_concurrent_rpcs {
            0 => 32,
            v @ 16..=1024 => v as usize,
            _ => return Err(TransportError::InvalidArgument),
        };
        let default_rpc_ms = match self.default_rpc_timeout_ms {
            0 => 30_000,
            v @ 1..=120_000 => v,
            _ => return Err(TransportError::InvalidArgument),
        };
        let max_rpc_ms = match self.max_rpc_timeout_ms {
            0 => 120_000,
            v @ 1..=120_000 => v,
            _ => return Err(TransportError::InvalidArgument),
        };
        if max_rpc_ms < default_rpc_ms {
            return Err(TransportError::InvalidArgument);
        }
        let writer_capacity = match self.writer_capacity {
            0 => 256,
            v @ 1..=1024 => v as usize,
            _ => return Err(TransportError::InvalidArgument),
        };
        let authorize_timeout = match self.authorize_timeout_ms {
            0 => Duration::from_millis(250),
            v @ 1..=5000 => Duration::from_millis(v.into()),
            _ => return Err(TransportError::InvalidArgument),
        };
        let terminal_read_ms = match self.terminal_read_timeout_ms {
            0 => 250,
            v @ 100..=1000 => v,
            _ => return Err(TransportError::InvalidArgument),
        };
        let idle_freshness_ms = match self.idle_freshness_ms {
            0 => terminal_read_ms,
            v if v >= terminal_read_ms && v <= 30_000 => v,
            _ => return Err(TransportError::InvalidArgument),
        };
        let terminal_read_timeout = Duration::from_millis(terminal_read_ms.into());
        let idle_freshness =
            (self.idle_freshness_ms != 0).then(|| Duration::from_millis(idle_freshness_ms.into()));
        let (binding_interval, binding_read_timeout) = if idle_freshness_ms <= 500 {
            (Duration::from_millis(250), Duration::from_millis(100))
        } else {
            let interval = Duration::from_millis((idle_freshness_ms / 2).into());
            (interval, terminal_read_timeout.min(interval))
        };
        let runtime = ConnectionConfig {
            max_outstanding,
            default_timeout: Duration::from_millis(default_rpc_ms.into()),
            max_rpc_timeout: Duration::from_millis(max_rpc_ms.into()),
            writer_capacity,
            ..ConnectionConfig::default()
        };
        runtime
            .validate()
            .map_err(|_| TransportError::InvalidArgument)?;
        Ok(ResolvedHostLimits {
            max_callbacks,
            runtime,
            authorize_timeout,
            terminal_read_timeout,
            idle_freshness,
            binding_interval,
            binding_read_timeout,
        })
    }
}

/// Unverified pre-proof routing information, not an application identity.
#[derive(Clone, uniffi::Record)]
pub struct KeyLookup {
    pub scope: String,
    pub server_key_id: u32,
    pub handle: Vec<u8>,
    pub epoch: u64,
}

/// The authenticated TCP channel used for admission and current-validity checks.
#[derive(Clone, uniffi::Record)]
pub struct VerifiedChannel {
    pub mode: ChannelMode,
    pub lookup: KeyLookup,
    pub handshake_hash: Vec<u8>,
    /// Listener-local notification/revocation target. Not a credential.
    pub peer_id: u64,
}

/// Application principal bound by the encrypted credential admission callback.
#[derive(Clone, uniffi::Record)]
pub struct BoundPeer {
    pub channel: VerifiedChannel,
    pub principal: String,
}

/// Method policy decides independently for each request. Withdraw closes the peer.
#[derive(uniffi::Enum)]
pub enum Admission {
    /// Permit this request to enter normal runtime admission.
    Allow,
    /// Reject only this request.
    Deny,
    /// Reject the request and withdraw this peer's principal binding.
    Withdraw,
}

/// One exact decision for the admitted principal, channel mode and canonical method.
#[derive(uniffi::Record)]
pub struct MethodRule {
    /// Exact value returned by `HostCallbacks::admit`, not a channel routing hint.
    pub principal: String,
    pub mode: ChannelMode,
    pub method: String,
    pub admission: Admission,
}

impl MethodRule {
    fn key(&self) -> (ChannelMode, &str, &str) {
        (self.mode, &self.principal, &self.method)
    }
}

/// Return application bytes or a public RPC error.
/// An error requires a registered, nonzero Syntra code; invalid codes fail the RPC as INTERNAL.
#[derive(uniffi::Enum)]
pub enum RpcReply {
    Payload { bytes: Vec<u8> },
    Error { code: i32, message: String },
}

/// Snapshot-only access to the original upstream request deadline or
/// the host establishment cutoff. Does not own the Rust request or its lease.
#[derive(uniffi::Object)]
pub struct WorkContext {
    deadline: Deadline,
    stop: CancellationToken,
    request_cancel: Option<CancelToken>,
    commit_gate: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

#[derive(Clone)]
enum Deadline {
    Upstream(ElapsedDeadline),
    Establishment(ElapsedClock, Instant),
}

/// Event-driven cancellation observer registered on a `WorkContext`.
#[uniffi::export(callback_interface)]
pub trait CancelObserver: Send + Sync {
    /// Invoked at most once when the associated `WorkContext` cancels or expires.
    /// Must return promptly without blocking or calling blocking transport methods.
    fn on_cancel(&self) -> Result<(), CallbackError>;
}

/// Active cancellation subscription; cancel or drop once work finishes to release it.
#[derive(uniffi::Object)]
pub struct CancelRegistration {
    done: CancellationToken,
}

#[uniffi::export]
impl CancelRegistration {
    /// Unregister the observer and stop watching for cancellation.
    pub fn cancel(&self) {
        self.done.cancel();
    }
}

impl Drop for CancelRegistration {
    fn drop(&mut self) {
        self.done.cancel();
    }
}

#[uniffi::export]
impl WorkContext {
    /// Remaining whole milliseconds (zero when less than 1ms or expired).
    pub fn remaining_millis(&self) -> u64 {
        self.remaining()
            .map_or(0, |remaining| remaining.as_millis() as u64)
    }

    /// Includes expiry, peer/host shutdown, and advisory request cancellation.
    pub fn is_cancelled(&self) -> bool {
        self.commit_gate.as_ref().is_some_and(|gate| !gate())
            || self.remaining().is_none()
            || self
                .request_cancel
                .as_ref()
                .is_some_and(CancelToken::is_cancelled)
            || self.stop.is_cancelled()
    }

    /// Register an observer invoked once if this context cancels or expires.
    /// Returns `None` if already cancelled (the observer is not invoked or retained).
    /// Cancel or drop the returned registration once work completes.
    pub fn observe_cancel(
        &self,
        observer: Box<dyn CancelObserver>,
    ) -> Option<Arc<CancelRegistration>> {
        if self.is_cancelled() {
            return None;
        }
        let handle = executor_handle().ok()?;
        let done = CancellationToken::new();
        let watcher_done = done.clone();
        let stop = self.stop.clone();
        let request_cancel = self.request_cancel.clone();
        let commit_gate = self.commit_gate.clone();
        let deadline = self.deadline.clone();
        let observer: Arc<dyn CancelObserver> = observer.into();
        handle.spawn(async move {
            let expired = async {
                match &deadline {
                    Deadline::Upstream(budget) => budget.expired().await,
                    Deadline::Establishment(clock, cutoff) => clock.sleep_until(*cutoff).await,
                }
            };
            let req_cancelled = async {
                match &request_cancel {
                    Some(token) => token.cancelled().await,
                    None => std::future::pending().await,
                }
            };
            let gate_revoked = async {
                match &commit_gate {
                    Some(gate) => {
                        let mut tick = tokio::time::interval(Duration::from_millis(10));
                        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                        loop {
                            if !gate() {
                                break;
                            }
                            tick.tick().await;
                        }
                    }
                    None => std::future::pending().await,
                }
            };
            let triggered = tokio::select! {
                biased;
                _ = watcher_done.cancelled() => false,
                _ = stop.cancelled() => true,
                _ = req_cancelled => true,
                _ = gate_revoked => true,
                _ = expired => true,
            };
            if triggered && !watcher_done.is_cancelled() {
                if let Ok(exec) = cancel_executor() {
                    let _ = exec
                        .spawn_blocking(move || {
                            let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
                                let _ = observer.on_cancel();
                            }));
                        })
                        .await;
                }
            }
        });
        Some(Arc::new(CancelRegistration { done }))
    }
}

impl WorkContext {
    pub(super) fn upstream(
        budget: ElapsedDeadline,
        stop: CancellationToken,
        request_cancel: Option<CancelToken>,
    ) -> Arc<Self> {
        Arc::new(Self {
            deadline: Deadline::Upstream(budget),
            stop,
            request_cancel,
            commit_gate: None,
        })
    }

    /// The coordinator can revoke commit eligibility before worker entry.
    pub(super) fn for_commit(
        budget: ElapsedDeadline,
        stop: CancellationToken,
        gate: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Arc<Self> {
        Arc::new(Self {
            deadline: Deadline::Upstream(budget),
            stop,
            request_cancel: None,
            commit_gate: Some(gate),
        })
    }

    fn remaining(&self) -> Option<Duration> {
        match &self.deadline {
            Deadline::Upstream(budget) => budget.remaining().ok(),
            Deadline::Establishment(clock, cutoff) => cutoff
                .checked_duration_since(clock.now())
                .filter(|duration| !duration.is_zero() && clock.is_continuous()),
        }
    }
}

/// Callbacks can run concurrently on Rust-owned threads. They must return after
/// cancellation, must not let their work outlive the return, and must not wait
/// on blocking transport methods (including from a delegated goroutine).
#[uniffi::export(callback_interface)]
pub trait HostCallbacks: Send + Sync {
    /// Pre-proof only. Check scope, key id, handle, epoch, expiry and revocation.
    /// `None` rejects; never grant identity or run application effects here.
    fn lookup_key(
        &self,
        context: Arc<WorkContext>,
        lookup: KeyLookup,
    ) -> Result<Option<Vec<u8>>, CallbackError>;

    /// Post-proof only. Verify explicit hello credentials and current principal
    /// binding; return a nonempty principal. Only live-policy Bootstrap accepts
    /// an explicit `anonymous` return. Bootstrap is not enrollment proof.
    fn admit(
        &self,
        context: Arc<WorkContext>,
        channel: VerifiedChannel,
        credential: Vec<u8>,
    ) -> Result<Option<String>, CallbackError>;

    /// Fresh channel validity for Returning connections, including
    /// while idle. Runs before and after admission; no principal inferred from
    /// the channel. Must finish promptly (upstream wait is capped at 100ms).
    fn binding_active(&self, channel: VerifiedChannel) -> Result<bool, CallbackError>;

    /// Run one opaque RPC after runtime admission.
    fn handle(
        &self,
        context: Arc<WorkContext>,
        peer: BoundPeer,
        method: String,
        payload: Vec<u8>,
    ) -> Result<RpcReply, CallbackError>;
}

/// Opt-in TCP admission and live method policy. As with HostCallbacks, work
/// must honor its context and must not wait on blocking transport methods.
#[uniffi::export(callback_interface)]
pub trait HostPolicyCallbacks: Send + Sync {
    /// Decide whether to read any handshake bytes from this accepted socket.
    fn accept_peer(
        &self,
        context: Arc<WorkContext>,
        peer: Arc<TcpPeer>,
    ) -> Result<bool, CallbackError>;

    /// Returning key routing and admission before proof. Neither the peer
    /// address nor these lookup fields authenticate an application principal.
    fn lookup_peer_key(
        &self,
        context: Arc<WorkContext>,
        peer: Arc<TcpPeer>,
        lookup: KeyLookup,
    ) -> Result<Option<Vec<u8>>, CallbackError>;

    /// Decide for a bound peer before request classification or dispatch.
    /// Deny rejects just this request; Withdraw also cancels the exact peer,
    /// even if this callback's waiter already timed out.
    fn authorize(
        &self,
        context: Arc<WorkContext>,
        peer: BoundPeer,
        method: String,
    ) -> Result<Admission, CallbackError>;

    /// Invoked once for each peer where `accept_peer` returned `true`, after
    /// transport, runtime, and peer callback workers have stopped and before
    /// `TcpPeer::wait_closed` or `TcpHost::close` completes. Must not call
    /// blocking transport lifecycle methods (`wait_closed`, `disconnect`, `close`).
    fn on_peer_closed(&self, peer_id: u64) -> Result<(), CallbackError>;
}

struct Settings {
    scope: Vec<u8>,
    key_id: u32,
    key: channel::Secret32,
    modes: Vec<ChannelMode>,
    callbacks: Arc<dyn HostCallbacks>,
    host_policy: Option<Arc<dyn HostPolicyCallbacks>>,
    callback_slots: Option<Arc<Semaphore>>,
    authorize_timeout: Duration,
    terminal_read_timeout: Duration,
    idle_freshness: Option<Duration>,
    binding_interval: Duration,
    binding_read_timeout: Duration,
    method_rules: Vec<MethodRule>,
    request_policy: Option<RequestPolicy>,
    limits: tcp::Limits,
    runtime: ConnectionConfig,
}

/// Both runtime hooks share per-connection state, but only verified hello
/// admission may populate the principal handed to handlers.
struct Binding {
    settings: Arc<Settings>,
    setup: Arc<WorkContext>,
    jobs: Arc<pump::PolicyJobs>,
    target: Arc<TcpPeer>,
    accepted_peer: Arc<AtomicBool>,
    authorizing: Arc<Semaphore>,
    peer: Arc<OnceLock<BoundPeer>>,
}

impl Binding {
    fn verified(&self, identity: &channel::VerifiedIdentity) -> VerifiedChannel {
        VerifiedChannel {
            mode: identity.context().mode.into(),
            // The upstream authenticated context is already validated UTF-8.
            lookup: lookup(
                identity.context(),
                String::from_utf8_lossy(&identity.context().scope).into_owned(),
            ),
            handshake_hash: identity.handshake_hash().to_vec(),
            peer_id: self.target.id,
        }
    }
}

fn lookup(context: &channel::Context, scope: String) -> KeyLookup {
    KeyLookup {
        scope,
        server_key_id: context.server_key_id,
        handle: context.handle.to_vec(),
        epoch: context.epoch,
    }
}

impl channel::KeyStore for Binding {
    fn lookup(&self, context: &channel::Context) -> Result<channel::Secret32, channel::Error> {
        let denied = || channel::Error::Authentication;
        if self.setup.is_cancelled() {
            return Err(denied());
        }
        let scope = String::from_utf8(context.scope.clone()).map_err(|_| denied())?;
        let lookup = lookup(context, scope);
        let bytes = match &self.settings.host_policy {
            Some(policy) => policy.lookup_peer_key(self.setup.clone(), self.target.clone(), lookup),
            None => self
                .settings
                .callbacks
                .lookup_key(self.setup.clone(), lookup),
        }
        .map_err(|_| denied())?
        .ok_or_else(denied)?;
        let key = secret(bytes).map_err(|_| denied())?;
        if self.setup.is_cancelled() {
            return Err(denied());
        }
        Ok(key)
    }
}

struct VerifiedAdmission {
    callbacks: Arc<dyn HostCallbacks>,
    setup: Arc<WorkContext>,
    jobs: Arc<pump::PolicyJobs>,
    channel: VerifiedChannel,
    peer: Arc<OnceLock<BoundPeer>>,
    callback_slots: Option<Arc<Semaphore>>,
    explicit_admission: bool,
}

fn valid_principal(subject: &str) -> bool {
    subject.len() <= 4096 && !subject.trim().is_empty()
}

// Legacy listeners retain a 16-slot global admission cap; host-policy listeners
// bound concurrent admissions with their configured listener callback budget.
const MAX_ADMISSIONS: usize = 16;
const MAX_ADMISSION_THREADS: usize = 1024;
static ADMISSION_SLOTS: Semaphore = Semaphore::const_new(MAX_ADMISSIONS);

fn admission_executor() -> Result<&'static Runtime, AuthError> {
    static EXECUTOR: OnceLock<Result<Runtime, ()>> = OnceLock::new();
    EXECUTOR
        .get_or_init(|| {
            Builder::new_current_thread()
                .max_blocking_threads(MAX_ADMISSION_THREADS)
                .build()
                .map_err(|_| ())
        })
        .as_ref()
        .map_err(|_| AuthError::unauthenticated())
}

// Fast, non-I/O socket acceptance runs in its own pool so slow admissions never
// starve incoming accept decisions.
const MAX_ACCEPTS: usize = 64;
static ACCEPT_SLOTS: Semaphore = Semaphore::const_new(MAX_ACCEPTS);

fn accept_executor() -> Result<&'static Runtime, ()> {
    static EXECUTOR: OnceLock<Result<Runtime, ()>> = OnceLock::new();
    EXECUTOR
        .get_or_init(|| {
            Builder::new_current_thread()
                .max_blocking_threads(MAX_ACCEPTS)
                .build()
                .map_err(|_| ())
        })
        .as_ref()
        .map_err(|_| ())
}

// Dedicated small pool for fast non-blocking CancelObserver notifications so
// cancellation delivery is never queued behind busy I/O callbacks.
const MAX_CANCEL_WORKERS: usize = 32;

fn cancel_executor() -> Result<&'static Runtime, ()> {
    static EXECUTOR: OnceLock<Result<Runtime, ()>> = OnceLock::new();
    EXECUTOR
        .get_or_init(|| {
            Builder::new_current_thread()
                .max_blocking_threads(MAX_CANCEL_WORKERS)
                .build()
                .map_err(|_| ())
        })
        .as_ref()
        .map_err(|_| ())
}

// Reserve global capacity before copying the full bounded RPC payload, and
// isolate pure request-cap classification from authority and handler pools.
const MAX_CLASSIFIERS: usize = 16;
static CLASSIFIER_SLOTS: Semaphore = Semaphore::const_new(MAX_CLASSIFIERS);

fn classifier_executor() -> Result<&'static Runtime, AuthError> {
    static EXECUTOR: OnceLock<Result<Runtime, ()>> = OnceLock::new();
    EXECUTOR
        .get_or_init(|| {
            Builder::new_current_thread()
                .max_blocking_threads(MAX_CLASSIFIERS)
                .build()
                .map_err(|_| ())
        })
        .as_ref()
        .map_err(|_| AuthError::denied())
}

impl Authenticator for VerifiedAdmission {
    fn authenticate(&self, credential: &[u8]) -> Result<Principal, AuthError> {
        if (!self.explicit_admission && credential.is_empty()) || self.setup.is_cancelled() {
            return Err(AuthError::unauthenticated());
        }
        let Deadline::Establishment(clock, cutoff) = &self.setup.deadline else {
            return Err(AuthError::unauthenticated());
        };
        let permit = match &self.callback_slots {
            Some(slots) => (
                None,
                Some(
                    slots
                        .clone()
                        .try_acquire_owned()
                        .map_err(|_| AuthError::unauthenticated())?,
                ),
            ),
            None => (
                Some(
                    ADMISSION_SLOTS
                        .try_acquire()
                        .map_err(|_| AuthError::unauthenticated())?,
                ),
                None,
            ),
        };
        let transport = Handle::current();
        let context = self.setup.clone();
        let callbacks = self.callbacks.clone();
        let channel = self.channel.clone();
        let mut credential = zeroize::Zeroizing::new(credential.to_vec());
        let job = {
            let _executor = admission_executor()?.enter();
            self.jobs
                .spawn(move || {
                    let _permit = permit;
                    if context.is_cancelled() {
                        return Err(CallbackError::Failed);
                    }
                    callbacks.admit(context, channel, std::mem::take(&mut *credential))
                })
                .map_err(|_| AuthError::unauthenticated())?
        };
        // The timer and stop token stay on the transport runtime. Neither this
        // wait nor the socket timeout joins or detaches the foreign callback.
        let principal = tokio::task::block_in_place(|| {
            transport.block_on(async {
                tokio::select! {
                    biased;
                    _ = clock.sleep_until(*cutoff) => Err(AuthError::unauthenticated()),
                    _ = self.setup.stop.cancelled() => Err(AuthError::unauthenticated()),
                    value = job => value.unwrap_or(Err(CallbackError::Failed)).map_err(|_| AuthError::unauthenticated()),
                }
            })
        })?
        .filter(|p| {
            valid_principal(p)
                && (p != "anonymous"
                    || (self.explicit_admission && self.channel.mode == ChannelMode::Bootstrap))
        })
        .ok_or_else(AuthError::unauthenticated)?;
        if self.setup.is_cancelled() {
            return Err(AuthError::unauthenticated());
        }
        self.peer
            .set(BoundPeer {
                channel: self.channel.clone(),
                principal: principal.clone(),
            })
            .map_err(|_| AuthError::unauthenticated())?;
        Ok(Principal::new(principal))
    }
}

impl pump::AuthenticatorFactory for Binding {
    fn create(
        &self,
        identity: &channel::VerifiedIdentity,
    ) -> Result<Arc<dyn Authenticator>, AuthError> {
        Ok(Arc::new(VerifiedAdmission {
            callbacks: self.settings.callbacks.clone(),
            setup: self.setup.clone(),
            jobs: self.jobs.clone(),
            channel: self.verified(identity),
            peer: self.peer.clone(),
            callback_slots: self.settings.callback_slots.clone(),
            explicit_admission: self.settings.host_policy.is_some(),
        }))
    }

    fn policy_jobs(&self) -> Option<Arc<pump::PolicyJobs>> {
        Some(self.jobs.clone())
    }

    fn connection_authorization(
        &self,
        identity: &channel::VerifiedIdentity,
    ) -> Result<Option<Arc<dyn pump::ConnectionAuthorization>>, AuthError> {
        if identity.context().mode == channel::Mode::Returning && self.terminal_policy().is_none() {
            return Ok(Some(Arc::new(CurrentBinding {
                callbacks: self.settings.callbacks.clone(),
                channel: self.verified(identity),
                jobs: self.jobs.clone(),
                stop: self.setup.stop.clone(),
                interval: self.settings.binding_interval,
                read_timeout: self.settings.binding_read_timeout,
            })));
        }
        Ok(None)
    }

    fn terminal_methods(
        &self,
        identity: &channel::VerifiedIdentity,
    ) -> Option<terminal::MethodPolicy> {
        let policy = self
            .terminal_policy()
            .filter(|_| identity.context().mode == channel::Mode::Returning)?;
        Some(terminal::MethodPolicy {
            methods: policy.terminal_methods.clone(),
            authority: Arc::new(ForeignAuthority {
                callbacks: policy.callbacks.clone(),
                channel: self.verified(identity),
                jobs: self.jobs.clone(),
                stop: self.setup.stop.clone(),
                commit_failed: Arc::default(),
            }),
            read_timeout: self.settings.terminal_read_timeout,
            idle_freshness: self.settings.idle_freshness,
        })
    }
}

impl Binding {
    fn terminal_policy(&self) -> Option<&RequestPolicy> {
        self.settings
            .request_policy
            .as_ref()
            .filter(|policy| !policy.terminal_methods.is_empty())
    }

    fn method_rule(&self, peer: &BoundPeer, method: &str) -> Option<&MethodRule> {
        let rules = &self.settings.method_rules;
        let key = (peer.channel.mode, peer.principal.as_str(), method);
        rules
            .binary_search_by(|rule| rule.key().cmp(&key))
            .ok()
            .and_then(|index| rules.get(index))
    }
}

struct CurrentBinding {
    callbacks: Arc<dyn HostCallbacks>,
    channel: VerifiedChannel,
    jobs: Arc<pump::PolicyJobs>,
    stop: CancellationToken,
    interval: Duration,
    read_timeout: Duration,
}

impl pump::ConnectionAuthorization for CurrentBinding {
    fn check(&self) -> BoxFuture<'_, Result<(), AuthError>> {
        Box::pin(async {
            let callbacks = self.callbacks.clone();
            let channel = self.channel.clone();
            let stop = self.stop.clone();
            // The outer validity gate owns a potentially shorter cutoff than
            // this trait exposes. Do not start queued work after it drops us.
            let waiting = stop.child_token();
            let _guard = waiting.clone().drop_guard();
            let valid = self
                .jobs
                .spawn(move || {
                    !waiting.is_cancelled() && callbacks.binding_active(channel).unwrap_or(false)
                })
                .map_err(|_| AuthError::unauthenticated())?
                .await
                .unwrap_or(false);
            if valid && !self.stop.is_cancelled() {
                Ok(())
            } else {
                Err(AuthError::unauthenticated())
            }
        })
    }

    fn interval(&self) -> Duration {
        self.interval
    }
    fn read_timeout(&self) -> Duration {
        self.read_timeout
    }
    fn close_timeout(&self) -> Duration {
        Duration::from_secs(1)
    }
}

impl Handler for Binding {
    fn authorize_before_dispatch<'a>(
        &'a self,
        principal: &'a Principal,
        method: &'a str,
        budget: ElapsedDeadline,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            let Some(policy) = self.settings.host_policy.clone() else {
                return Ok(());
            };
            let peer = self
                .peer
                .get()
                .filter(|peer| peer.principal == principal.subject)
                .ok_or_else(AuthError::unauthenticated)?;
            // If a previous wait timed out, refuse to dispatch around its
            // unresolved decision. It can still withdraw this connection.
            let in_flight = self
                .authorizing
                .clone()
                .try_acquire_owned()
                .map_err(|_| AuthError::denied())?;
            let permit = self
                .settings
                .callback_slots
                .as_ref()
                .ok_or_else(AuthError::denied)?
                .clone()
                .try_acquire_owned()
                .map_err(|_| AuthError::denied())?;
            let wait = budget
                .limited_to(self.settings.authorize_timeout)
                .map_err(|_| AuthError::denied())?;
            let stop = self.setup.stop.clone();
            let waiting = stop.child_token();
            let _cancel_wait = waiting.clone().drop_guard();
            let context = WorkContext::upstream(wait.clone(), waiting, None);
            let peer = peer.clone();
            let method = method.to_owned();
            let withdraw = stop.clone();
            let job = self
                .jobs
                .spawn(move || {
                    let (_in_flight, _permit) = (in_flight, permit);
                    if context.is_cancelled() {
                        return Err(CallbackError::Failed);
                    }
                    let decision = policy.authorize(context, peer, method);
                    if matches!(decision, Ok(Admission::Withdraw)) {
                        withdraw.cancel();
                    }
                    decision
                })
                .map_err(|_| AuthError::denied())?;
            tokio::select! {
                biased;
                _ = stop.cancelled() => Err(AuthError::unauthenticated()),
                _ = wait.expired() => Err(AuthError::denied()),
                result = job => match result {
                    Ok(Ok(Admission::Allow)) if wait.check().is_ok() && !stop.is_cancelled() => Ok(()),
                    Ok(Ok(Admission::Withdraw)) => Err(AuthError::unauthenticated()),
                    _ => Err(AuthError::denied()),
                },
            }
        })
    }

    fn select_request_budget<'a>(
        &'a self,
        _: &'a Principal,
        method: &'a str,
        payload: &'a [u8],
        budget: ElapsedDeadline,
    ) -> BoxFuture<'a, Result<Option<Duration>, AuthError>> {
        Box::pin(async move {
            let Some(policy) = self
                .settings
                .request_policy
                .as_ref()
                .filter(|p| p.budget_methods.contains(method))
            else {
                return Ok(None);
            };
            let peer = self.peer.get().ok_or_else(AuthError::denied)?;
            if self.settings.host_policy.is_none()
                && !self
                    .method_rule(peer, method)
                    .is_some_and(|rule| matches!(rule.admission, Admission::Allow))
            {
                return Ok(None);
            }
            let stop = self.setup.stop.child_token();
            let _cancel_wait = stop.clone().drop_guard();
            let permit = CLASSIFIER_SLOTS
                .try_acquire()
                .map_err(|_| AuthError::denied())?;
            let wait = budget
                .limited_to(CLASSIFIER_WAIT)
                .map_err(|_| AuthError::denied())?;
            let context = WorkContext::upstream(wait.clone(), stop.clone(), None);
            let callbacks = policy.callbacks.clone();
            let (peer, method, payload) = (peer.clone(), method.to_owned(), payload.to_vec());
            let job = {
                let _executor = classifier_executor()?.enter();
                self.jobs
                    .spawn(move || {
                        let _permit = permit;
                        if context.is_cancelled() {
                            return Err(CallbackError::Failed);
                        }
                        callbacks.request_cap(context, peer, method, payload)
                    })
                    .map_err(|_| AuthError::denied())?
            };
            tokio::select! {
                biased;
                _ = wait.expired() => Err(AuthError::denied()),
                _ = stop.cancelled() => Err(AuthError::denied()),
                value = job => {
                    wait.check().map_err(|_| AuthError::denied())?;
                    value.ok().and_then(Result::ok).map(|cap| cap.map(|ms| Duration::from_millis(ms.into()))).ok_or_else(AuthError::denied)
                },
            }
        })
    }

    fn authorize_with_budget(
        &self,
        principal: &Principal,
        method: &str,
        budget: ElapsedDeadline,
    ) -> Result<(), AuthError> {
        let peer = self
            .peer
            .get()
            .filter(|peer| peer.principal == principal.subject)
            .ok_or_else(AuthError::unauthenticated)?;
        if self.setup.stop.is_cancelled() {
            return Err(AuthError::unauthenticated());
        }
        let live = || budget.remaining().is_ok();
        if !live() {
            return Err(AuthError::denied());
        }
        // Only a local recheck under the lifecycle read guard. The async policy
        // must already have allowed this request before the runtime gets here.
        if self.settings.host_policy.is_some() {
            return Ok(());
        }
        let decision = self.method_rule(peer, method);
        match decision.map(|rule| &rule.admission) {
            Some(Admission::Withdraw) => Err(AuthError::unauthenticated()),
            Some(Admission::Allow) if live() => Ok(()),
            _ => Err(AuthError::denied()),
        }
    }

    fn handle(&self, _: String, _: Vec<u8>, _: CancelToken) -> HandlerFut {
        Box::pin(async { HandlerOutcome::error(ErrorCode::Internal, "missing request context") })
    }

    fn handle_with_context(
        &self,
        method: String,
        payload: Vec<u8>,
        cancel: CancelToken,
        lease: ExecutionLease,
        request: RequestContext,
    ) -> HandlerFut {
        let Some(peer) = self.peer.get().cloned() else {
            return Box::pin(async {
                HandlerOutcome::error(ErrorCode::Unauthenticated, "credential not accepted")
            });
        };
        let callback_permit = match &self.settings.callback_slots {
            Some(slots) => match slots.clone().try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    return Box::pin(async {
                        HandlerOutcome::error(
                            ErrorCode::ResourceExhausted,
                            "handler capacity unavailable",
                        )
                    });
                }
            },
            None => None,
        };
        let callbacks = self.settings.callbacks.clone();
        let terminal = self
            .terminal_policy()
            .filter(|p| {
                p.terminal_methods.contains_key(&method)
                    && peer.channel.mode == ChannelMode::Returning
            })
            .map(|p| p.callbacks.clone());
        let jobs = self.jobs.clone();
        let context =
            WorkContext::upstream(request.budget(), self.setup.stop.clone(), Some(cancel));
        Box::pin(async move {
            let effect_guard = request.clone();
            let job = jobs.spawn(move || {
                let (_lease, _permit) = (lease, callback_permit);
                if !effect_guard.may_start_effects() || context.is_cancelled() {
                    return Err(CallbackError::Failed);
                }
                if let Some(terminal) = terminal {
                    match terminal.prepare_terminal(
                        context.clone(),
                        peer.clone(),
                        method.clone(),
                        payload.clone(),
                    )? {
                        TerminalDecision::Retire {
                            expected_revision,
                            operation,
                        } => return Ok(Err((expected_revision, operation))),
                        TerminalDecision::Reject => {
                            return Ok(Ok(RpcReply::Error {
                                code: ErrorCode::FailedPrecondition.as_i32(),
                                message: "terminal request refused".into(),
                            }))
                        }
                        TerminalDecision::Error { code, message } => {
                            return Ok(Ok(RpcReply::Error { code, message }))
                        }
                        TerminalDecision::PassThrough if context.is_cancelled() => {
                            return Err(CallbackError::Failed)
                        }
                        TerminalDecision::PassThrough => {}
                    }
                }
                if !effect_guard.may_start_effects() || context.is_cancelled() {
                    return Err(CallbackError::Failed);
                }
                callbacks.handle(context, peer, method, payload).map(Ok)
            });
            let Ok(job) = job else {
                return HandlerOutcome::error(
                    ErrorCode::ResourceExhausted,
                    "handler capacity unavailable",
                );
            };
            match job.await {
                Ok(Ok(Err((revision, operation)))) => request
                    .retire_with_operation(revision, operation)
                    .await
                    .unwrap_or_else(|_| {
                        HandlerOutcome::error(
                            ErrorCode::FailedPrecondition,
                            "terminal request refused",
                        )
                    }),
                Ok(Ok(Ok(RpcReply::Payload { bytes }))) => HandlerOutcome::Payload(bytes),
                Ok(Ok(Ok(RpcReply::Error { code, message }))) => {
                    match ErrorCode::from_i32_lossy(code) {
                        (ErrorCode::Unspecified, _) | (_, Some(_)) => {
                            HandlerOutcome::error(ErrorCode::Internal, "invalid handler error code")
                        }
                        (code, None) => HandlerOutcome::error(code, message),
                    }
                }
                _ => HandlerOutcome::error(ErrorCode::Internal, "handler failed"),
            }
        })
    }
}

struct Target {
    host: Arc<Host>,
    peer: Arc<TcpPeer>,
}
type Targets = Arc<Mutex<HashMap<u64, Target>>>;

/// One TCP socket generation, available before Noise and retained after closure.
#[derive(uniffi::Object)]
pub struct TcpPeer {
    id: u64,
    remote: SocketAddr,
    stop: CancellationToken,
    joined: watch::Receiver<Option<Result<(), TransportError>>>,
}

#[uniffi::export]
impl TcpPeer {
    /// Listener-local generation ID; not proof of identity.
    pub fn peer_id(&self) -> u64 {
        self.id
    }

    /// Numeric IP and port observed by the accepting TCP socket.
    pub fn remote_address(&self) -> String {
        self.remote.to_string()
    }

    /// Abort this exact generation without waiting for its workers.
    pub fn cancel(&self) {
        self.stop.cancel();
    }

    /// Wait for carrier, runtime, and callback workers without cancelling them.
    /// Only call outside callbacks. A timeout leaves the join available for retry.
    pub fn wait_closed(&self, timeout_ms: u32) -> Result<(), TransportError> {
        let wait = elapsed_wait(timeout_ms, Duration::from_secs(30))?;
        blocking(self.join(wait))
    }
}

impl TcpPeer {
    async fn join(&self, wait: Duration) -> Result<(), TransportError> {
        let mut joined = self.joined.clone();
        let result =
            bounded_wait(wait, &CancelToken::new(), joined.wait_for(Option::is_some)).await;
        match result {
            Ok(Ok(result)) => result.clone().unwrap_or(Err(TransportError::Internal)),
            Ok(Err(_)) => Err(TransportError::Internal),
            Err(_) => Err(TransportError::ShutdownIncomplete),
        }
    }
}

/// The listener, supervisor and every accepted peer (including incomplete work).
#[derive(uniffi::Object)]
pub struct TcpHost {
    address: String,
    targets: Targets,
    stop: CancellationToken,
    owner: tokio::sync::Mutex<JoinHandle<Result<(), TransportError>>>,
    closed: OnceLock<Result<(), TransportError>>,
}

/// Bind a numeric IP/port and begin serving with an immutable, default-deny policy.
#[uniffi::export]
pub fn listen_tcp(
    config: TcpHostConfig,
    callbacks: Box<dyn HostCallbacks>,
) -> Result<Arc<TcpHost>, TransportError> {
    listen_inner(config, None, callbacks, None, None)
}

/// Bind with opt-in bounded request classification and terminal ordering.
#[uniffi::export]
pub fn listen_tcp_with_request_policy(
    config: TcpHostConfig,
    callbacks: Box<dyn HostCallbacks>,
    policy: TcpRequestPolicy,
    policy_callbacks: Box<dyn RequestPolicyCallbacks>,
) -> Result<Arc<TcpHost>, TransportError> {
    listen_inner(
        config,
        None,
        callbacks,
        Some(RequestPolicy::new(policy, policy_callbacks)?),
        None,
    )
}

/// Bind with accepted-peer control, explicit capacity/timeout bounds, and live
/// per-RPC authorization instead of the static method table. Request caps and
/// terminal ordering remain opt-in.
#[uniffi::export]
pub fn listen_tcp_with_host_policy(
    config: TcpHostConfig,
    limits: TcpHostLimits,
    callbacks: Box<dyn HostCallbacks>,
    policy: TcpRequestPolicy,
    policy_callbacks: Box<dyn RequestPolicyCallbacks>,
    host_policy: Box<dyn HostPolicyCallbacks>,
) -> Result<Arc<TcpHost>, TransportError> {
    listen_inner(
        config,
        Some(limits),
        callbacks,
        Some(RequestPolicy::new(policy, policy_callbacks)?),
        Some(host_policy.into()),
    )
}

fn listen_inner(
    config: TcpHostConfig,
    host_limits: Option<TcpHostLimits>,
    callbacks: Box<dyn HostCallbacks>,
    request_policy: Option<RequestPolicy>,
    host_policy: Option<Arc<dyn HostPolicyCallbacks>>,
) -> Result<Arc<TcpHost>, TransportError> {
    let key = secret(config.server_private_key)?;
    let address = config
        .address
        .parse::<SocketAddr>()
        .map_err(|_| TransportError::InvalidArgument)?;
    if !matches!(
        config.modes.as_slice(),
        [_] | [ChannelMode::Bootstrap, ChannelMode::Returning]
            | [ChannelMode::Returning, ChannelMode::Bootstrap]
    ) || !(1..=100_000).contains(&config.max_connections)
    {
        return Err(TransportError::InvalidArgument);
    }
    let scope = config.scope.into_bytes();
    channel::Context {
        mode: channel::Mode::Bootstrap,
        carrier: channel::Carrier::Tcp,
        server_key_id: config.server_key_id,
        scope: scope.clone(),
        handle: [0; 8],
        epoch: 0,
    }
    .encode()
    .map_err(|_| TransportError::InvalidArgument)?;
    let mut method_rules = if host_policy.is_none() {
        config.method_rules
    } else {
        Vec::new()
    };
    if method_rules.len() > 256
        || method_rules.iter().any(|rule| {
            !config.modes.contains(&rule.mode)
                || !valid_principal(&rule.principal)
                || rule.principal == "anonymous"
                || syntra_core::validate_method(&rule.method).is_err()
        })
    {
        return Err(TransportError::InvalidArgument);
    }
    if request_policy.as_ref().is_some_and(|policy| {
        policy.terminal_methods.keys().any(|method| {
            if host_policy.is_some() {
                !config.modes.contains(&ChannelMode::Returning)
            } else {
                !method_rules.iter().any(|rule| {
                    rule.mode == ChannelMode::Returning
                        && rule.method == *method
                        && matches!(rule.admission, Admission::Allow)
                })
            }
        })
    }) {
        return Err(TransportError::InvalidArgument);
    }
    method_rules.sort_unstable_by(|a, b| a.key().cmp(&b.key()));
    if method_rules
        .iter()
        .zip(method_rules.iter().skip(1))
        .any(|(a, b)| a.key() == b.key())
    {
        return Err(TransportError::InvalidArgument);
    }
    let resolved = host_limits.map(TcpHostLimits::resolve).transpose()?;
    let (
        callback_slots,
        runtime,
        authorize_timeout,
        terminal_read_timeout,
        idle_freshness,
        binding_interval,
        binding_read_timeout,
    ) = match resolved {
        Some(limits) => (
            Some(Arc::new(Semaphore::new(limits.max_callbacks))),
            limits.runtime,
            limits.authorize_timeout,
            limits.terminal_read_timeout,
            limits.idle_freshness,
            limits.binding_interval,
            limits.binding_read_timeout,
        ),
        None => (
            None,
            ConnectionConfig::default(),
            Duration::from_millis(250),
            Duration::from_millis(250),
            None,
            Duration::from_millis(250),
            Duration::from_millis(100),
        ),
    };
    let limits = tcp::Limits::default();
    let attempt_timeout = elapsed_wait(
        config.attempt_timeout_ms,
        limits.channel_timeout.min(runtime.handshake_timeout),
    )?;
    let settings = Arc::new(Settings {
        scope,
        key_id: config.server_key_id,
        key,
        modes: config.modes,
        callbacks: callbacks.into(),
        host_policy,
        callback_slots,
        authorize_timeout,
        terminal_read_timeout,
        idle_freshness,
        binding_interval,
        binding_read_timeout,
        method_rules,
        request_policy,
        limits: tcp::Limits {
            attempt_timeout,
            ..limits
        },
        runtime,
    });
    blocking(async move {
        let maximum = config.max_connections as usize;
        let listener = tcp::Listener::bind(address, maximum).await?;
        let address = listener.local_addr()?.to_string();
        let targets = Targets::default();
        let stop = CancellationToken::new();
        let owner = tokio::spawn(serve(
            listener,
            maximum,
            settings,
            targets.clone(),
            stop.clone(),
        ));
        Ok(Arc::new(TcpHost {
            address,
            stop,
            targets,
            owner: tokio::sync::Mutex::new(owner),
            closed: OnceLock::new(),
        }))
    })
}

#[uniffi::export]
impl TcpHost {
    /// Bound address, including the assigned port when using port zero.
    pub fn local_address(&self) -> String {
        self.address.clone()
    }

    /// Snapshot of ready, live listener-local peer IDs.
    pub fn peer_ids(&self) -> Vec<u64> {
        let targets = self.targets.lock().unwrap_or_else(|e| e.into_inner());
        let mut ids: Vec<_> = targets
            .iter()
            .filter(|(_, target)| !target.host.is_closed() && !target.peer.stop.is_cancelled())
            .map(|(&id, _)| id)
            .collect();
        ids.sort_unstable();
        ids
    }

    /// Enqueue a notification on one live generation. Success is not peer receipt.
    pub fn notify(
        &self,
        peer_id: u64,
        payload: Vec<u8>,
        timeout_ms: u32,
        cancel: Arc<Cancellation>,
    ) -> Result<(), TransportError> {
        let wait = elapsed_wait(timeout_ms, Duration::from_secs(120))?;
        blocking(async {
            let (host, stop) = {
                let targets = self.targets.lock().map_err(|_| TransportError::Internal)?;
                let target = targets.get(&peer_id).ok_or(TransportError::Closed)?;
                (target.host.clone(), target.peer.stop.clone())
            };
            bounded_wait(wait, &cancel.0, async {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => Err(TransportError::Closed),
                    result = host.notify(payload) => Ok(result?),
                }
            })
            .await?
        })
    }

    /// Non-blocking notification enqueue on one live generation. Safe from any
    /// thread without entering the async executor or blocking on internal locks.
    /// Returns ResourceExhausted when the writer queue is full or peer lookup,
    /// connection state, or emission fencing is momentarily contended. Returns
    /// Closed before the host publishes the peer in `peer_ids`, or once the peer
    /// is closing, fenced, or gone. Success is not proof of peer receipt.
    pub fn try_notify(&self, peer_id: u64, payload: Vec<u8>) -> Result<(), TransportError> {
        let (host, stop) = {
            let targets = match self.targets.try_lock() {
                Ok(targets) => targets,
                Err(std::sync::TryLockError::WouldBlock) => {
                    return Err(TransportError::ResourceExhausted);
                }
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(TransportError::Internal);
                }
            };
            let target = targets.get(&peer_id).ok_or(TransportError::Closed)?;
            (target.host.clone(), target.peer.stop.clone())
        };
        if stop.is_cancelled() {
            return Err(TransportError::Closed);
        }
        host.try_notify(payload).map_err(TransportError::from)
    }

    /// Fence a specific admitted generation and wait for its transport and callbacks.
    pub fn disconnect(&self, peer_id: u64, timeout_ms: u32) -> Result<(), TransportError> {
        let wait = elapsed_wait(timeout_ms, Duration::from_secs(30))?;
        blocking(async {
            let peer = {
                let targets = self.targets.lock().map_err(|_| TransportError::Internal)?;
                let target = targets.get(&peer_id).ok_or(TransportError::Closed)?;
                target.peer.clone()
            };
            peer.cancel();
            peer.join(wait).await
        })
    }

    /// Stop and join the listener and every peer. A timeout leaves ownership
    /// intact so a later call can finish joining, not restart work.
    pub fn close(&self, timeout_ms: u32) -> Result<(), TransportError> {
        let wait = elapsed_wait(timeout_ms, Duration::from_secs(30))?;
        blocking(async {
            self.stop.cancel();
            match bounded_wait(wait, &CancelToken::new(), async {
                let mut owner = self.owner.lock().await;
                if let Some(result) = self.closed.get() {
                    return result.clone();
                }
                let result = (&mut *owner).await.unwrap_or(Err(TransportError::Internal));
                self.closed.get_or_init(|| result).clone()
            })
            .await
            {
                Ok(result) => result,
                Err(_) => Err(TransportError::ShutdownIncomplete),
            }
        })
    }
}

impl Drop for TcpHost {
    fn drop(&mut self) {
        // The supervisor still owns its JoinSet. Only explicit close attests join.
        self.stop.cancel();
    }
}

async fn serve(
    listener: tcp::Listener,
    maximum: usize,
    settings: Arc<Settings>,
    targets: Targets,
    stop: CancellationToken,
) -> Result<(), TransportError> {
    let mut workers = JoinSet::new();
    let mut id = 0u64;
    let clock = ElapsedClock::new();
    let result = loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => break Ok(()),
            finished = workers.join_next(), if !workers.is_empty() => {
                if !matches!(finished, Some(Ok(Ok(())))) { break Err(TransportError::Internal); }
            }
            socket = listener.accept_socket(), if workers.len() < maximum => {
                let socket = match socket { Ok(socket) => socket, Err(error) => break Err(error.into()) };
                let Some(next) = id.checked_add(1) else { break Err(TransportError::ResourceExhausted) };
                id = next;
                let budget = match pump::EstablishmentBudget::new(clock.clone(), settings.limits.attempt_timeout) {
                    Ok(budget) => budget,
                    Err(error) => break Err(error.into()),
                };
                let jobs = match pump::PolicyJobs::new((settings.runtime.max_outstanding + 4).min(1024)) {
                    Ok(jobs) => jobs,
                    Err(error) => break Err(error.into()),
                };
                let setup = Arc::new(WorkContext { deadline: Deadline::Establishment(clock.clone(), budget.deadline()), stop: stop.child_token(), request_cancel: None, commit_gate: None });
                let (completed, joined) = watch::channel(None);
                let target = Arc::new(TcpPeer { id, remote: socket.remote_addr(), stop: setup.stop.clone(), joined });
                let binding = Arc::new(Binding {
                    settings: settings.clone(),
                    setup,
                    jobs, target, accepted_peer: Arc::new(AtomicBool::new(false)), authorizing: Arc::new(Semaphore::new(1)), peer: Arc::default(),
                });
                workers.spawn(serve_peer(socket, binding, budget, targets.clone(), clock.clone(), completed));
            }
        }
    };
    stop.cancel();
    drop(listener);
    let mut result = result;
    while let Some(finished) = workers.join_next().await {
        if !matches!(finished, Ok(Ok(()))) {
            result = Err(TransportError::Internal);
        }
    }
    result
}

/// Use public native TCP record I/O and the bounded core parser, never header
/// offsets or custom wire rules. The peek is an untrusted demux hint: replay
/// exactly that record and have the upstream accept path verify it again.
async fn accept(
    socket: tcp::AdmittedStream,
    binding: Arc<Binding>,
    budget: pump::EstablishmentBudget,
    owner: Arc<pump::AcceptOwner>,
) -> Result<tcp::HostHandle, pump::Error> {
    let settings = &binding.settings;
    if let Some(policy) = settings.host_policy.clone() {
        let permit = ACCEPT_SLOTS
            .try_acquire()
            .map_err(|_| pump::Error::Authentication)?;
        let context = binding.setup.clone();
        let peer = binding.target.clone();
        let accepted_flag = binding.accepted_peer.clone();
        let job = {
            let _executor = accept_executor()
                .map_err(|_| pump::Error::Authentication)?
                .enter();
            binding.jobs.spawn(move || {
                let _permit = permit;
                if context.is_cancelled() {
                    return false;
                }
                let ok = policy.accept_peer(context, peer).unwrap_or(false);
                if ok {
                    accepted_flag.store(true, Ordering::Release);
                }
                ok
            })?
        };
        if !job.await.unwrap_or(false) || binding.setup.is_cancelled() {
            return Err(pump::Error::Authentication);
        }
    }
    let mut reader = tcp::StreamReader(socket);
    let first = budget
        .run(reader.read_record(channel::MAX_WRAPPER))
        .await??;
    let (hint, _) = channel::Context::parse_first(&first)?;
    if !settings.modes.contains(&hint.mode.into()) {
        return Err(pump::Error::Authentication);
    }
    let mut replay = tcp::StreamWriter(Vec::new());
    budget.run(replay.write_record(&first)).await??;
    let (read, write) = tokio::io::split(reader.0);
    let socket = tokio::io::join(std::io::Cursor::new(replay.0).chain(read), write);
    let security = channel::ServerConfig {
        mode: hint.mode,
        carrier: channel::Carrier::Tcp,
        server_key_id: settings.key_id,
        scope: settings.scope.clone(),
        private_key: channel::Secret32::from_borrowed(settings.key.expose()),
        store: Some(binding.clone()),
    };
    // The shared total cap is <= both rc.9 phase limits; the peek must not
    // renew the original channel cutoff when upstream starts its phase timer.
    let stop = binding.setup.stop.clone();
    tcp::accept_stream_owned(
        socket,
        &security,
        binding.clone(),
        binding.clone(),
        (settings.runtime.clone(), settings.limits.clone()),
        (budget, owner),
        Arc::new(move || !stop.is_cancelled()),
    )
    .await
}

async fn serve_peer(
    socket: tcp::AdmittedStream,
    binding: Arc<Binding>,
    budget: pump::EstablishmentBudget,
    targets: Targets,
    clock: ElapsedClock,
    completed: watch::Sender<Option<Result<(), TransportError>>>,
) -> Result<(), TransportError> {
    let stop = &binding.setup.stop;
    let cutoff = budget.deadline();
    let owner = Arc::new(pump::AcceptOwner::default());
    let accepted = tokio::select! {
        biased;
        _ = stop.cancelled() => Ok(None),
        _ = clock.sleep_until(cutoff) => Ok(None),
        handle = AssertUnwindSafe(accept(socket, binding.clone(), budget, owner.clone())).catch_unwind() => handle.map(Result::ok),
    };
    let mut result = accepted
        .as_ref()
        .map(|_| ())
        .map_err(|_| TransportError::Internal);
    let runtime = owner.take_host();
    if let Ok(Some(mut handle)) = accepted {
        // Keep the target through teardown so a retry of disconnect can join.
        targets.lock().unwrap_or_else(|e| e.into_inner()).insert(
            binding.target.id,
            Target {
                host: handle.host.clone(),
                peer: binding.target.clone(),
            },
        );
        let mut closed = handle.host.subscribe_close();
        tokio::select! {
            biased;
            _ = stop.cancelled() => {},
            _ = closed.wait_for(|closed| *closed) => {},
        }
        stop.cancel();
        loop {
            let transport = AssertUnwindSafe(handle.shutdown_transport(CLOSE_GRACE))
                .catch_unwind()
                .await;
            let runtime = handle.host.shutdown_report();
            if matches!(transport, Ok(Ok(pump::TransportShutdown::Complete)))
                && runtime.phase == ShutdownPhase::Complete
            {
                if runtime.failed_tasks != 0 {
                    result = Err(TransportError::Internal);
                }
                break;
            }
            if !matches!(transport, Ok(Ok(_))) {
                result = Err(TransportError::Internal);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    } else if let Some(host) = runtime {
        stop.cancel();
        // Inline accept has dropped the carrier; a pre-pump Host has no
        // carrier children to join. Never acknowledge an adopted pump early.
        if host.shutdown_report().transport_tasks == 0 {
            host.acknowledge_transport_closed();
        }
        host.on_transport_lost().await;
        loop {
            let report = host.shutdown(CLOSE_GRACE).await?;
            if report.phase == ShutdownPhase::Complete {
                if report.failed_tasks != 0 {
                    result = Err(TransportError::Internal);
                }
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    stop.cancel();
    // Dropping the waiter does not stop a started callback. Even a panicking
    // worker must not detach the remaining jobs or release the peer slot early.
    loop {
        match AssertUnwindSafe(binding.jobs.shutdown(&clock, Duration::ZERO))
            .catch_unwind()
            .await
        {
            Ok(Ok(pump::TransportShutdown::Complete)) => break,
            Ok(Ok(_)) => {}
            _ => result = Err(TransportError::Internal),
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    targets
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&binding.target.id);
    if binding.accepted_peer.load(Ordering::Acquire) {
        if let Some(policy) = binding.settings.host_policy.clone() {
            let peer_id = binding.target.id;
            let closed = tokio::task::spawn_blocking(move || {
                std::panic::catch_unwind(AssertUnwindSafe(|| policy.on_peer_closed(peer_id)))
            })
            .await;
            if !matches!(closed, Ok(Ok(Ok(())))) {
                result = Err(TransportError::Internal);
            }
        }
    }
    completed.send_replace(Some(result.clone()));
    result
}
