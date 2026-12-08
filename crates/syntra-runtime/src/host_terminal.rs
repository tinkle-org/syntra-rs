//! Opt-in, connection-local terminal receipt coordination. No wire extension.
use super::*;
use crate::elapsed::{ElapsedClock, ElapsedDeadline};
use futures_util::future::BoxFuture;
use std::sync::atomic::Ordering;

pub(super) const MAX_RECEIPT_FRAME_BYTES: usize = 1024;

/// Check a candidate success payload at the largest request ID for this version.
pub fn receipt_payload_fits(payload: &[u8]) -> bool {
    bounded_receipt_frame(u64::MAX, 1, payload).is_some()
}

fn bounded_receipt_frame(id: u64, version: u32, payload: &[u8]) -> Option<Frame> {
    if payload.len() > MAX_RECEIPT_FRAME_BYTES {
        return None; // Avoid copying an oversized policy entry.
    }
    let frame = Frame {
        version,
        request_id: id,
        body: Some(Body::Result(RpcResult {
            outcome: Some(outcome_payload(payload.to_vec())),
        })),
    };
    (prost::Message::encoded_len(&frame) <= MAX_RECEIPT_FRAME_BYTES).then_some(frame)
}

/// SDK-generated private operation owner. Persist `as_bytes()` atomically with
/// the conditional durable transition; never send it to a peer or log it.
#[derive(Clone, PartialEq, Eq)]
pub struct ReservationId([u8; 32]);
impl ReservationId {
    /// Private storage representation, for the trusted authority adapter only.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Immutable claim issued by the actual host after method authorization. The
/// adapter is already bound to scope/enrollment through the factory's verified
/// identity. The fresh reservation binds that binding to this connection/call.
#[derive(Clone)]
pub struct Transition {
    /// Fresh private owner, recorded in the same transaction as withdrawal.
    pub reservation: ReservationId,
    /// Expected active revision, nonzero and below u64::MAX. The committed
    /// revision must be strictly newer; adjacent revisions are not required.
    pub expected_revision: u64,
    /// Authenticated application identity from this host's bound session.
    pub principal: Principal,
    /// Host-configured operation, never supplied by request payload bytes.
    pub method: String,
    operation: Arc<[u8]>,
}

impl Transition {
    /// Bounded, opaque authority data produced by trusted request policy.
    /// It is local to this reservation and is never eligible for wire output.
    pub fn operation(&self) -> &[u8] {
        &self.operation
    }
}

/// Operation-aware authoritative observation. Adapters must use bounded fresh
/// reads, record ownership atomically, and represent every superseding withdrawal
/// as HardDenied (including otherwise idempotent external revocation).
pub enum Observation {
    /// Binding remains active at this revision.
    Active {
        /// Current monotonically ordered active authority revision.
        revision: u64,
    },
    /// The exact conditional operation committed durably with receipt conditions.
    OwnedCommitted {
        /// Exact private owner recorded by the durable transition.
        reservation: ReservationId,
        /// Active revision conditionally replaced by this operation.
        expected_revision: u64,
        /// Strictly newer committed revision. The first accepted owned revision
        /// is pinned for this reservation; subsequent evidence must match it.
        revision: u64,
    },
    /// External withdrawal, expiry, or superseding denial.
    HardDenied,
    /// Error, stale/uncertain evidence, or unresolved transition cause.
    Unknown,
}

/// Fresh private identity of a non-superseded withdrawal, not proof of its application result.
pub struct OwnedWithdrawal {
    /// Owner persisted with the withdrawal (not copied from an unverified claim).
    pub reservation: ReservationId,
    /// Active revision replaced by this owner.
    pub expected_revision: u64,
    /// Strictly newer, immutable withdrawal revision.
    pub revision: u64,
}

/// Fresh evidence for a method with host-configured outcome choices.
pub enum OutcomeEvidence {
    /// Ordinary authority; `OwnedCommitted` only proves a fixed-method result.
    Binding(Observation),
    /// Known exact withdrawal, but no durable application result yet. Never writable.
    OwnedPending(OwnedWithdrawal),
    /// The same withdrawal plus this operation's immutable durable result.
    OwnedOutcome {
        /// Fresh evidence that the withdrawal is still authoritative.
        withdrawal: OwnedWithdrawal,
        /// One-based index into the method's configured payloads; zero is invalid.
        outcome_id: u8,
    },
}

/// Trusted application durability boundary. A successful callback is deliberately
/// not commit evidence: fresh authority reads decide eligibility. Commit ownership
/// must be visible there before `commit` returns. Retain a lease in any spawned
/// or blocking work until it actually ends. The SDK cannot prove DB durability.
pub trait Authority: Send + Sync {
    /// Read current authority; `None` is ordinary, pre-reservation validity.
    /// Each invocation must start a fresh authoritative read, with no stale
    /// replica/cache evidence. The whole read is bounded by Policy::read_timeout.
    /// Future construction/polls must be nonblocking. Independently spawned
    /// storage work remains the adapter's accounted-for cleanup responsibility.
    fn observe(&self, transition: Option<Transition>) -> BoxFuture<'_, Observation>;

    /// Fresh read with a clock-bound deadline already restricted by the read
    /// timeout, prior freshness and (after reservation) the operation cutoff.
    /// Queueing never restarts these bounds. Construction/polls must be
    /// nonblocking; cooperative storage adapters should honor this budget.
    /// Existing adapters delegate to `observe` unchanged.
    fn observe_with_budget(
        &self,
        transition: Option<Transition>,
        _budget: ElapsedDeadline,
    ) -> BoxFuture<'_, Observation> {
        self.observe(transition)
    }

    /// Fresh read for a reserved outcome method. Ordinary and fixed-method reads
    /// still use `observe_with_budget`. Legacy evidence cannot prove an outcome ID.
    fn observe_outcome_with_budget(
        &self,
        transition: Transition,
        budget: ElapsedDeadline,
    ) -> BoxFuture<'_, OutcomeEvidence> {
        Box::pin(async move {
            OutcomeEvidence::Binding(self.observe_with_budget(Some(transition), budget).await)
        })
    }
    /// Own the application mutation: conditionally commit expected revision,
    /// withdrawal, private owner, and every fixed-receipt condition in the same
    /// transaction. For outcome methods, persist the application effect and its
    /// immutable result together under that same operation's private owner. The
    /// handler must not mutate after awaiting `retire`.
    /// Return carries no proof; errors/uncertainty must be observable as Unknown.
    fn commit(&self, transition: Transition, lease: ExecutionLease) -> BoxFuture<'_, ()>;

    /// Conditional mutation with the original operation cutoff (teardown tail
    /// excluded), never a fresh phase timeout. Check/bound cooperative DB work
    /// using this budget, and retain the lease until actual work ends. Timeout
    /// cannot prove rollback or prevent an uncooperative late durable commit;
    /// late completion never restores receipt eligibility. The default delegates
    /// to `commit` so existing authority implementations remain compatible.
    fn commit_with_budget(
        &self,
        transition: Transition,
        lease: ExecutionLease,
        _budget: ElapsedDeadline,
    ) -> BoxFuture<'_, ()> {
        self.commit(transition, lease)
    }

    /// Repeat the local start check at actual worker entry if commit is queued.
    /// A denial cannot stop a commit that has already passed its start check.
    fn commit_with_start_gate(
        &self,
        transition: Transition,
        lease: ExecutionLease,
        budget: ElapsedDeadline,
        may_start: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if may_start() {
                self.commit_with_budget(transition, lease, budget).await;
            }
        })
    }
}

/// Fixed host policy. No default policy exists. Payload must be non-sensitive.
#[derive(Clone)]
pub struct Policy {
    /// Exact method permitted to reserve a terminal result.
    pub method: String,
    /// Immutable success bytes copied and encoded before any transition.
    pub payload: Vec<u8>,
    /// Adapter bound to this verified connection's scope/enrollment authority.
    pub authority: Arc<dyn Authority>,
    /// Maximum time for each authoritative read and its start-based freshness
    /// bound, 100..=1000 ms. Idle refresh runs at half the idle freshness bound.
    /// The 100 ms minimum leaves a 50 ms renewal margin for coarse timers and
    /// scheduling; it is not a scheduling guarantee or permission to use expired
    /// evidence. Reads must finish before both prior freshness and the cutoff.
    pub read_timeout: Duration,
}

/// Immutable, non-sensitive success payloads for one authorized method.
#[derive(Clone)]
pub enum MethodReceipts {
    /// Legacy receipt, requires `OwnedCommitted`.
    Fixed(Vec<u8>),
    /// One to eight payloads, indexed by authority outcome IDs starting at one.
    Outcomes(Vec<Vec<u8>>),
}
impl MethodReceipts {
    fn payloads(&self) -> &[Vec<u8>] {
        match self {
            Self::Fixed(bytes) => std::slice::from_ref(bytes),
            Self::Outcomes(entries) => entries,
        }
    }
}

/// Per-binding policy. All configured methods share one complete connection authority.
#[derive(Clone)]
pub struct MethodPolicy {
    /// Only exact method names in this table may reserve a receipt.
    pub methods: std::collections::BTreeMap<String, MethodReceipts>,
    /// Bound to the verified identity, including all superseding denials.
    pub authority: Arc<dyn Authority>,
    /// Same per-read and terminal freshness bounds as `Policy::read_timeout` (100..=1000 ms).
    pub read_timeout: Duration,
    /// Optional idle freshness window while active (`read_timeout..=30s`).
    /// When `None`, defaults to `read_timeout`. Terminal reservation and commit
    /// always tighten freshness back to `read_timeout`.
    pub idle_freshness: Option<Duration>,
}
impl MethodPolicy {
    /// Effective idle freshness window while the connection is active.
    pub fn idle_freshness(&self) -> Duration {
        self.idle_freshness.unwrap_or(self.read_timeout)
    }
}
impl From<Policy> for MethodPolicy {
    fn from(policy: Policy) -> Self {
        Self {
            methods: [(policy.method, MethodReceipts::Fixed(policy.payload))].into(),
            authority: policy.authority,
            read_timeout: policy.read_timeout,
            idle_freshness: None,
        }
    }
}

/// Local reservation failure; contains no storage diagnostics or private IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Default-disabled, unsupported driver, wrong method, or anonymous binding.
    Unsupported,
    /// Already reserved/selected, denied, expired, oversized, or unavailable.
    Unavailable,
}

/// Unforgeable request context, issued only for this admitted handler invocation.
/// Keeping a copy also keeps the actual execution lease. It grants no permission
/// on another host or generation and never accepts a peer-selected receipt.
#[derive(Clone)]
pub struct RequestContext {
    host: Weak<Host>,
    id: u64,
    version: u32,
    method: String,
    deadline: Instant,
    clock: ElapsedClock,
    lease: Option<ExecutionLease>,
}
impl RequestContext {
    /// Bind an admitted call to its host, method, and original deadline.
    pub(super) fn new(
        host: Weak<Host>,
        id: u64,
        version: u32,
        method: String,
        deadline: Instant,
        clock: ElapsedClock,
    ) -> Self {
        Self {
            host,
            id,
            version,
            method,
            deadline,
            clock,
            lease: None,
        }
    }

    /// Readonly request-wide deadline on the host's original elapsed clock.
    /// Clones preserve the same cutoff and expire even if retained after dispatch.
    /// Cooperative storage/I/O callers should check it and bound their operations;
    /// timeout does not prove that external work or a durable commit stopped.
    pub fn budget(&self) -> ElapsedDeadline {
        self.clock.deadline_at(self.deadline)
    }

    /// Recheck before starting actual worker effects after a queue or read-only
    /// preparation. A successful check is a start point, not future authority.
    pub fn may_start_effects(&self) -> bool {
        let Some(host) = self.host.upgrade() else {
            return false;
        };
        let state = host.conn.shared.state.try_read();
        let Ok(state) = state else {
            return false;
        };
        host.request_admission_open(&state)
            && !host.conn.shared.principal_withdrawn.load(Ordering::Acquire)
            && self.budget().check().is_ok()
            && host.carrier_authority_current()
            && host.calls.lock().unwrap().pending.contains_key(&self.id)
    }
    /// Keep actual application execution accounted for while the context survives.
    pub(super) fn with_lease(mut self, lease: ExecutionLease) -> Self {
        self.lease = Some(lease);
        self
    }

    /// Fence/quiesce, invoke `Authority::commit` for the application transaction,
    /// verify its owned evidence, and return the configured handler outcome AFTER
    /// commit. Return it promptly without further mutation or waiting for output.
    /// A retained SDK owner closes on loss/deadline even if this waiter is dropped.
    /// Expected revision zero or u64::MAX is refused before mutation or fencing.
    /// Before reservation, a valid connection can carry a normal refusal result.
    /// After reservation, failure keeps ordinary output fenced and closes instead.
    pub async fn retire(&self, expected_revision: u64) -> Result<HandlerOutcome, Refused> {
        self.retire_with_operation(expected_revision, Vec::new())
            .await
    }

    /// Retire with up to 4096 opaque bytes from the trusted application adapter.
    /// Use these only to identify the durable operation to the authority.
    pub async fn retire_with_operation(
        &self,
        expected_revision: u64,
        operation: Vec<u8>,
    ) -> Result<HandlerOutcome, Refused> {
        if operation.len() > 4096 {
            return Err(Refused::Unavailable);
        }
        let host = self.host.upgrade().ok_or(Refused::Unavailable)?;
        let coordinator = host
            .terminal
            .lock()
            .unwrap()
            .clone()
            .ok_or(Refused::Unsupported)?;
        if !coordinator.policy.methods.contains_key(&self.method) {
            return Err(Refused::Unsupported);
        }
        let session = host
            .bound_id
            .lock()
            .unwrap()
            .as_deref()
            .and_then(|id| host.sessions.get(id))
            .filter(|s| s.principal != Principal::anonymous())
            .ok_or(Refused::Unsupported)?;
        let lease = self.lease.clone().ok_or(Refused::Unavailable)?;
        let (done, completed) = oneshot::channel();
        // Workers retain a lifecycle read guard from their final dispatch check
        // through synchronous application-hook construction or recovery dispatch.
        // Exclusive acquisition closes that entire check/callback gap. Recheck
        // every precondition below after waiting, without holding the raw-I/O
        // coordinator gate across application code or this await.
        let state = host.conn.shared.state.write().await;
        {
            // Same gate as first-terminal selection; no await or app code here.
            let calls = host.calls.lock().unwrap();
            if *state != ConnectionState::Active
                || !calls.pending.contains_key(&self.id)
                || host.is_closed()
                || host.conn.lifecycle_blocked()
                || host.conn.writer_is_fenced()
                || host.conn.shared.shutdown_requested.load(Ordering::Acquire)
                || host.conn.shared.principal_withdrawn.load(Ordering::Acquire)
                || calls.delivery_stopped
            {
                return Err(Refused::Unavailable);
            }
            coordinator.reserve(
                &self.method,
                self.id,
                self.version,
                self.deadline,
                expected_revision,
                (session.principal, operation.into()),
            )?;
            host.conn
                .shared
                .terminal_fenced
                .store(true, Ordering::Release);
        }
        drop(state);
        host.close_recovery();
        // Install cleanup BEFORE mutation and keep it independently of the waiter.
        let owner = coordinator.clone();
        let sender = host.conn.clone();
        let calls = host.calls.clone();
        let sessions = host.sessions.clone();
        let bound = host.bound_id.lock().unwrap().clone();
        let task = spawn_task(async move {
            let result = owner.perform(lease, &sender).await;
            let _ = done.send(result);
            owner.wait_end().await;
            owner.abort();
            calls.lock().unwrap().stop_delivery("terminal retirement");
            sender.on_transport_lost().await;
            if let Some(bound) = bound {
                sessions.unbind(&bound);
            }
        });
        host.conn.shared.tasks.register(task);
        completed.await.map_err(|_| Refused::Unavailable)?
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
/// Sticky local lifecycle; only exact owned evidence advances receipt eligibility.
enum Phase {
    Active,
    Reserved,
    Committing,
    Committed,
    Selected,
    Consumed,
    Finished,
    Aborted,
}
/// One reservation's immutable identity/output and start-based authority deadline.
struct State {
    phase: Phase,
    claim: Option<Transition>,
    /// First accepted withdrawal revision, pinned even before a result exists.
    withdrawal_revision: Option<u64>,
    /// Prevalidated correlated frames. Only the pinned entry can reach the writer.
    frames: Vec<Vec<u8>>,
    final_index: Option<usize>,
    id: u64,
    cutoff: Instant,
    deadline: Instant,
    fresh_until: Option<Instant>,
}
impl State {
    fn final_bytes(&self) -> Option<&[u8]> {
        self.final_index.map(|i| self.frames[i].as_slice())
    }

    /// Validate and pin both halves of the proof. None is a positive pending
    /// observation, not permission to forget a previously observed final ID.
    fn accept_owned(&mut self, withdrawal: OwnedWithdrawal, index: Option<usize>) -> bool {
        if !matches!(
            self.phase,
            Phase::Committing | Phase::Committed | Phase::Selected | Phase::Consumed
        ) || !self.claim.as_ref().is_some_and(|claim| {
            claim.reservation == withdrawal.reservation
                && claim.expected_revision == withdrawal.expected_revision
        }) || withdrawal.revision <= withdrawal.expected_revision
            || self
                .withdrawal_revision
                .is_some_and(|r| r != withdrawal.revision)
            || index.is_some_and(|i| i >= self.frames.len())
            || (self.final_index.is_some() && self.final_index != index)
        {
            return false;
        }
        self.withdrawal_revision = Some(withdrawal.revision);
        self.final_index = index;
        true
    }
}

/// Typed sole-writer message. Only a conforming native TCP driver may install
/// this bridge. Queue admission and complete local writing are distinct facts.
#[doc(hidden)]
pub enum DriverCommand {
    /// Acknowledge only after every active ordinary frame is complete; discard
    /// all unstarted ordinary frames. Never acknowledge a partial frame.
    Barrier(oneshot::Sender<()>),
    /// Single exact result with its retained output accounting charge.
    Receipt(TerminalOutput),
}

/// Non-cloneable exact selected output; its charge lives through carrier handoff.
#[doc(hidden)]
pub struct TerminalOutput {
    bytes: Vec<u8>,
    reservation: ReservationId,
    _charge: execution::BudgetPermit,
}
impl TerminalOutput {
    /// Immutable prevalidated frame, excluding the inner four-byte prefix.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Shared sticky classifier used by selection, reader, writer and watchdog.
#[doc(hidden)]
pub struct Coordinator {
    policy: MethodPolicy,
    clock: ElapsedClock,
    state: Mutex<State>,
    commands: mpsc::Sender<DriverCommand>,
    changed: Notify,
    reads: tokio::sync::Mutex<()>,
    io_gate: Mutex<()>,
}
impl Coordinator {
    /// Any reservation or terminal state suppresses unstarted ordinary output.
    pub(super) fn fenced(&self) -> bool {
        self.state.lock().unwrap().phase != Phase::Active
    }
    /// Whether ordinary frames may start. Call immediately before encryption.
    pub fn ordinary_allowed(&self) -> bool {
        !self.fenced()
    }
    /// Start an ordinary record sequence atomically with the reservation fence.
    /// A sequence started here must finish in full before Barrier is acknowledged.
    /// Valid fenced frames are suppressed; invalid authority is a fatal refusal.
    pub fn start_ordinary<T>(&self, start: impl FnOnce() -> T) -> Result<Option<T>, Refused> {
        let _io = self.io_gate.lock().unwrap();
        let mut s = self.state.lock().unwrap();
        if !self.valid(&s) {
            s.phase = Phase::Aborted;
            self.changed.notify_waiters();
            return Err(Refused::Unavailable);
        }
        if s.phase != Phase::Active {
            return Ok(None);
        }
        drop(s);
        Ok(Some(start()))
    }
    /// Original final retirement deadline, never a new phase budget.
    pub fn deadline(&self) -> Option<Instant> {
        let s = self.state.lock().unwrap();
        (s.phase != Phase::Active).then_some(s.deadline)
    }
    /// Proof/output cutoff with the teardown tail excluded.
    pub fn cutoff(&self) -> Option<Instant> {
        let s = self.state.lock().unwrap();
        (s.phase != Phase::Active).then_some(s.cutoff)
    }
    /// Read bound shared with the native authorization wrapper.
    pub fn read_timeout(&self) -> Duration {
        self.policy.read_timeout
    }
    /// Effective idle freshness window while active.
    pub fn idle_freshness(&self) -> Duration {
        self.policy.idle_freshness()
    }
    /// Linearize a nonblocking carrier poll with sticky local denial. No policy
    /// callback or await may occur in `poll`. Reader polls cannot flush TCP output.
    pub fn with_io<T>(&self, poll: impl FnOnce() -> T) -> Option<T> {
        let _io = self.io_gate.lock().unwrap();
        let mut s = self.state.lock().unwrap();
        if !self.valid(&s) {
            s.phase = Phase::Aborted;
            self.changed.notify_waiters();
            return None;
        }
        drop(s);
        Some(poll())
    }
    /// Per-raw-poll check, including TCP prefix/payload polls in one future poll.
    pub fn raw_allowed(&self) -> bool {
        self.valid(&self.state.lock().unwrap())
    }
    /// First poll consumes the exact grant under the same local gate as denial.
    pub fn with_receipt_io<T>(
        &self,
        output: &TerminalOutput,
        first: &mut bool,
        poll: impl FnOnce() -> T,
    ) -> Option<T> {
        let _io = self.io_gate.lock().unwrap();
        if *first {
            self.consume(output).ok()?;
            *first = false;
        }
        let mut s = self.state.lock().unwrap();
        if s.phase != Phase::Consumed
            || s.final_bytes() != Some(output.bytes())
            || !s
                .claim
                .as_ref()
                .is_some_and(|c| c.reservation == output.reservation)
            || !self.valid(&s)
        {
            s.phase = Phase::Aborted;
            self.changed.notify_waiters();
            return None;
        }
        drop(s);
        Some(poll())
    }
    /// Check local freshness and cutoff without I/O or renewal; exact ties deny.
    fn valid(&self, s: &State) -> bool {
        self.clock.is_continuous()
            && !matches!(s.phase, Phase::Aborted | Phase::Finished)
            && (s.phase == Phase::Active || self.clock.now() < s.cutoff)
            && s.fresh_until.is_some_and(|until| self.clock.now() < until)
    }
    /// Sticky failure; a late owned observation cannot restore permission.
    pub fn abort(&self) {
        let _io = self.io_gate.lock().unwrap();
        self.state.lock().unwrap().phase = Phase::Aborted;
        self.changed.notify_waiters();
    }

    /// Validate and pre-encode once, then install a fresh private operation owner.
    fn reserve(
        &self,
        method: &str,
        id: u64,
        version: u32,
        request_deadline: Instant,
        revision: u64,
        (principal, operation): (Principal, Arc<[u8]>),
    ) -> Result<(), Refused> {
        let now = self.clock.now();
        let deadline = request_deadline.min(now + Duration::from_secs(5));
        let budget = deadline.saturating_duration_since(now);
        let tail = (budget / 4).min(Duration::from_millis(250));
        let receipts = self
            .policy
            .methods
            .get(method)
            .ok_or(Refused::Unsupported)?;
        let mut frames = Vec::with_capacity(receipts.payloads().len());
        for payload in receipts.payloads() {
            let frame = bounded_receipt_frame(id, version, payload).ok_or(Refused::Unavailable)?;
            frames.push(
                encode_frame(&frame, syntra_core::ValidationContext::active(version))
                    .map_err(|_| Refused::Unavailable)?,
            );
        }
        let _io = self.io_gate.lock().unwrap();
        let mut s = self.state.lock().unwrap();
        if s.phase != Phase::Active
            || !self.valid(&s)
            || tail.is_zero()
            || budget <= self.policy.read_timeout * 2 + tail
            || revision == 0
            || revision == u64::MAX
        {
            return Err(Refused::Unavailable);
        }
        let mut random = [0; 32];
        fill_random(&mut random).map_err(|_| Refused::Unavailable)?;
        s.claim = Some(Transition {
            reservation: ReservationId(random),
            expected_revision: revision,
            principal,
            method: method.to_owned(),
            operation,
        });
        s.phase = Phase::Reserved;
        s.id = id;
        s.frames = frames;
        s.deadline = deadline;
        s.cutoff = deadline - tail;
        // Tighten active idle_freshness down to at most one read_timeout window
        // immediately on reservation while keeping concurrent in-flight I/O alive
        // until perform()'s immediate refresh re-anchors freshness.
        s.fresh_until = s
            .fresh_until
            .map(|until| until.min(now + self.policy.read_timeout));
        self.changed.notify_waiters();
        Ok(())
    }

    /// Fresh typed read. Reads serialize, while the mutation uses no local lock;
    /// its durable ownership record bridges the commit/callback-return interval.
    pub async fn refresh(&self) -> Result<(), Refused> {
        self.read_evidence(false).await
    }

    /// The commit waiter alone can advance to Committed, with a fresh final read.
    async fn read_evidence(&self, require_final: bool) -> Result<(), Refused> {
        let read_window = || {
            let _io = self.io_gate.lock().unwrap();
            let mut s = self.state.lock().unwrap();
            let start = self.clock.now();
            if !self.clock.is_continuous()
                || matches!(s.phase, Phase::Aborted | Phase::Finished)
                || s.fresh_until.is_some_and(|until| start >= until)
                || (s.phase != Phase::Active && start >= s.cutoff)
            {
                s.phase = Phase::Aborted;
                self.changed.notify_waiters();
                return Err(Refused::Unavailable);
            }
            let deadline = start + self.policy.read_timeout;
            let deadline =
                deadline
                    .min(s.fresh_until.unwrap_or(deadline))
                    .min(if s.phase == Phase::Active {
                        deadline
                    } else {
                        s.cutoff
                    });
            Ok((start, deadline, s.claim.clone()))
        };
        let (_, wait_deadline, _) = read_window()?;
        // Retain observation order through classification, not merely through
        // the adapter await. A later success must not overtake an earlier denial
        // waiting to publish at the serialized carrier gate.
        let _read = match self
            .clock
            .timeout_until(wait_deadline, self.reads.lock())
            .await
        {
            Ok(read) => read,
            Err(_) => {
                self.abort();
                return Err(Refused::Unavailable);
            }
        };
        // Queue entry bounds only the wait. The preceding serialized read may
        // have renewed freshness; start this observation against CURRENT state.
        // Recheck sticky denial/expiry before constructing any adapter future.
        let (start, deadline, claim) = read_window()?;
        let receipts = claim
            .as_ref()
            .and_then(|c| self.policy.methods.get(&c.method));
        let budget = self.clock.deadline_at(deadline);
        let read = async {
            match (receipts, claim) {
                (Some(MethodReceipts::Outcomes(_)), Some(c)) => {
                    self.policy
                        .authority
                        .observe_outcome_with_budget(c, budget)
                        .await
                }
                (_, claim) => OutcomeEvidence::Binding(
                    self.policy
                        .authority
                        .observe_with_budget(claim, budget)
                        .await,
                ),
            }
        };
        let result = self.clock.timeout_until(deadline, read).await;
        let _io = self.io_gate.lock().unwrap();
        let mut s = self.state.lock().unwrap();
        let good = if self.clock.now() >= deadline
            || !self.clock.is_continuous()
            || s.phase == Phase::Aborted
            || s.fresh_until.is_some_and(|until| self.clock.now() >= until)
        {
            false
        } else {
            match result {
                Ok(OutcomeEvidence::Binding(Observation::Active { revision })) => {
                    s.phase == Phase::Active
                        || (matches!(s.phase, Phase::Reserved | Phase::Committing)
                            && s.withdrawal_revision.is_none()
                            && s.claim
                                .as_ref()
                                .is_some_and(|c| c.expected_revision == revision))
                }
                Ok(OutcomeEvidence::Binding(Observation::OwnedCommitted {
                    reservation,
                    expected_revision,
                    revision,
                })) if matches!(receipts, Some(MethodReceipts::Fixed(_))) => s.accept_owned(
                    OwnedWithdrawal {
                        reservation,
                        expected_revision,
                        revision,
                    },
                    Some(0),
                ),
                Ok(OutcomeEvidence::OwnedPending(w)) => s.accept_owned(w, None),
                Ok(OutcomeEvidence::OwnedOutcome {
                    withdrawal,
                    outcome_id,
                }) => outcome_id
                    .checked_sub(1)
                    .is_some_and(|i| s.accept_owned(withdrawal, Some(usize::from(i)))),
                _ => false,
            }
        };
        if !good || (require_final && (s.phase != Phase::Committing || s.final_index.is_none())) {
            s.phase = Phase::Aborted;
            self.changed.notify_waiters();
            return Err(Refused::Unavailable);
        }
        if require_final {
            s.phase = Phase::Committed;
        }
        let freshness = if s.phase == Phase::Active {
            self.policy.idle_freshness()
        } else {
            self.policy.read_timeout
        };
        s.fresh_until = Some(start + freshness);
        Ok(())
    }

    /// Cross the whole-frame barrier, retain commit work, and verify owned proof.
    async fn perform(
        self: &Arc<Self>,
        lease: ExecutionLease,
        sender: &Connection,
    ) -> Result<HandlerOutcome, Refused> {
        let cutoff = self.cutoff().ok_or(Refused::Unavailable)?;
        let result = self
            .clock
            .timeout_until(cutoff, async {
                self.refresh().await?;
                let (ack, boundary) = oneshot::channel();
                self.commands
                    .send(DriverCommand::Barrier(ack))
                    .await
                    .map_err(|_| Refused::Unavailable)?;
                boundary.await.map_err(|_| Refused::Unavailable)?;
                self.refresh().await?;
                let claim = {
                    let mut s = self.state.lock().unwrap();
                    if s.phase != Phase::Reserved || !self.valid(&s) {
                        return Err(Refused::Unavailable);
                    }
                    s.phase = Phase::Committing;
                    s.claim.clone().ok_or(Refused::Unavailable)?
                };
                let authority = self.policy.authority.clone();
                let budget = self.clock.deadline_at(cutoff);
                let owner = Arc::downgrade(self);
                let may_start = Arc::new(move || {
                    owner.upgrade().is_some_and(|owner| {
                        let state = owner.state.lock().unwrap();
                        state.phase == Phase::Committing && owner.valid(&state)
                    })
                });
                let (completed, completion) = oneshot::channel();
                // Actual authority work has its own retained task and lease. The
                // result/close deadline may drop this waiter, never that task.
                let task = spawn_task(async move {
                    let _lease = lease.clone();
                    if budget.check().is_ok() {
                        authority
                            .commit_with_start_gate(claim, lease, budget, may_start)
                            .await;
                    }
                    let _ = completed.send(());
                });
                sender.shared.tasks.register(task);
                completion.await.map_err(|_| Refused::Unavailable)?;
                self.read_evidence(true).await?;
                let s = self.state.lock().unwrap();
                if s.phase != Phase::Committed {
                    return Err(Refused::Unavailable);
                }
                Ok(HandlerOutcome::Payload(
                    self.final_payload(&s).ok_or(Refused::Unavailable)?.to_vec(),
                ))
            })
            .await;
        match result {
            Ok(Ok(outcome)) if self.clock.now() < cutoff && self.clock.is_continuous() => {
                Ok(outcome)
            }
            _ => {
                self.abort();
                Err(Refused::Unavailable)
            }
        }
    }
    /// Payload corresponding to the immutable prevalidated frame index.
    fn final_payload<'a>(&'a self, s: &State) -> Option<&'a [u8]> {
        self.policy
            .methods
            .get(&s.claim.as_ref()?.method)?
            .payloads()
            .get(s.final_index?)
            .map(Vec::as_slice)
    }
    /// Mirror first-terminal selection; mismatched or failed outcomes abort.
    pub(super) fn select(&self, id: u64, outcome: &HandlerOutcome) {
        let mut s = self.state.lock().unwrap();
        if s.phase == Phase::Active || s.id != id {
            return;
        }
        if s.phase == Phase::Committed
            && self.valid(&s)
            && matches!(outcome, HandlerOutcome::Payload(p) if Some(p.as_slice()) == self.final_payload(&s))
        {
            s.phase = Phase::Selected;
        } else {
            s.phase = Phase::Aborted;
            self.changed.notify_waiters();
        }
    }
    /// Transfer only the exact selected frame and its charge to the sole writer.
    pub(super) fn emit(&self, id: u64, bytes: Vec<u8>, charge: execution::BudgetPermit) {
        let s = self.state.lock().unwrap();
        if s.id != id {
            return;
        }
        if s.phase != Phase::Selected
            || s.final_bytes() != Some(bytes.as_slice())
            || !self.valid(&s)
        {
            drop(s);
            self.abort();
            return;
        }
        let Some(claim) = &s.claim else {
            drop(s);
            self.abort();
            return;
        };
        if self
            .commands
            .try_send(DriverCommand::Receipt(TerminalOutput {
                bytes,
                reservation: claim.reservation.clone(),
                _charge: charge,
            }))
            .is_err()
        {
            drop(s);
            self.abort();
        }
    }
    /// Consume once at the final first carrier poll, after a fresh observation.
    /// Subsequent polls may finish only this retained ciphertext sequence.
    pub fn consume(&self, output: &TerminalOutput) -> Result<(), Refused> {
        let mut s = self.state.lock().unwrap();
        if s.phase != Phase::Selected
            || s.final_bytes() != Some(output.bytes())
            || !s
                .claim
                .as_ref()
                .is_some_and(|c| c.reservation == output.reservation)
            || !self.valid(&s)
        {
            s.phase = Phase::Aborted;
            return Err(Refused::Unavailable);
        }
        s.phase = Phase::Consumed;
        Ok(())
    }
    /// Complete local handoff, not peer acknowledgement or joined cleanup.
    pub fn written(&self) {
        self.state.lock().unwrap().phase = Phase::Finished;
        self.changed.notify_waiters();
    }
    /// Retain cleanup ownership until completion, sticky denial, or original cutoff.
    async fn wait_end(&self) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let (phase, cutoff) = {
                let s = self.state.lock().unwrap();
                (s.phase, s.cutoff)
            };
            if matches!(phase, Phase::Aborted | Phase::Finished) {
                return;
            }
            tokio::select! { _ = changed => {}, _ = self.clock.sleep_until(cutoff) => return }
        }
    }

    /// Wait until the next refresh point, waking early if the coordinator leaves
    /// `Active` or terminates so terminal transitions switch to `read_timeout / 2`.
    pub async fn wait_refresh(&self, start: Instant, end: Instant) {
        let changed = self.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let (phase, cutoff) = {
            let s = self.state.lock().unwrap();
            (s.phase, (s.phase != Phase::Active).then_some(s.cutoff))
        };
        if matches!(phase, Phase::Aborted | Phase::Finished) {
            return;
        }
        let step = if phase == Phase::Active {
            self.policy.idle_freshness() / 2
        } else {
            self.policy.read_timeout / 2
        };
        let next = (start + step).min(cutoff.unwrap_or(end));
        tokio::select! {
            biased;
            _ = changed => {}
            _ = self.clock.sleep_until(next) => {}
        }
    }
}

impl Host {
    /// Trusted driver integration boundary, not an application enable switch.
    ///
    /// Caller must own the sole encrypted TCP writer, implement every command's
    /// full-frame barrier, final fresh typed observation, one-use raw-poll gate,
    /// and bounded ciphertext retirement. Raw/FFI/WASM drivers cannot use this.
    /// Install before hello. Other authorization monitors must remain coordinated.
    #[doc(hidden)]
    pub fn install_terminal_tcp(&self, policy: Policy) -> Result<Arc<Coordinator>, Refused> {
        self.install_terminal_methods_tcp(policy.into())
    }

    /// Method-specific form of `install_terminal_tcp`, with the same driver obligations.
    #[doc(hidden)]
    pub fn install_terminal_methods_tcp(
        &self,
        policy: MethodPolicy,
    ) -> Result<Arc<Coordinator>, Refused> {
        // Before hello, size for the widest version this host can negotiate and any RPC ID.
        let max_version = self
            .host_supported
            .iter()
            .copied()
            .max()
            .unwrap_or(syntra_core::MAX_VERSION);
        if cfg!(target_arch = "wasm32")
            || policy.read_timeout < Duration::from_millis(100)
            || policy.read_timeout > Duration::from_millis(1000)
            || policy
                .idle_freshness
                .is_some_and(|idle| idle < policy.read_timeout || idle > Duration::from_secs(30))
            || policy.methods.is_empty()
            || policy.methods.iter().any(|(method, receipts)| {
                let entries = receipts.payloads();
                syntra_core::validate_method(method).is_err()
                    || !(1..=8).contains(&entries.len())
                    || entries
                        .iter()
                        .any(|p| bounded_receipt_frame(u64::MAX, max_version, p).is_none())
            })
        {
            return Err(Refused::Unsupported);
        }
        let mut slot = self.terminal.lock().unwrap();
        if slot.is_some() || self.bound_id.lock().unwrap().is_some() {
            return Err(Refused::Unsupported);
        }
        let (commands, receiver) = mpsc::channel(2);
        let now = self.conn.shared.clock.now();
        let coordinator = Arc::new(Coordinator {
            policy,
            clock: self.conn.shared.clock.clone(),
            commands,
            changed: Notify::new(),
            reads: tokio::sync::Mutex::new(()),
            io_gate: Mutex::new(()),
            state: Mutex::new(State {
                phase: Phase::Active,
                claim: None,
                withdrawal_revision: None,
                id: 0,
                frames: vec![],
                final_index: None,
                cutoff: now,
                deadline: now,
                fresh_until: None,
            }),
        });
        self.calls.lock().unwrap().terminal = Some(coordinator.clone());
        *slot = Some(coordinator.clone());
        *self.terminal_commands.lock().unwrap() = Some(receiver);
        Ok(coordinator)
    }
    /// Native driver's connection-local classifier; absent on ordinary hosts.
    #[doc(hidden)]
    pub fn terminal_coordinator(&self) -> Option<Arc<Coordinator>> {
        self.terminal.lock().unwrap().clone()
    }
    /// Move the typed channel into the sole installed writer, exactly once.
    #[doc(hidden)]
    pub fn take_terminal_commands(&self) -> Option<mpsc::Receiver<DriverCommand>> {
        self.terminal_commands.lock().unwrap().take()
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "host_terminal_budget_tests.rs"]
mod budget_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "host_terminal_outcome_tests.rs"]
mod outcome_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    /// Reject impractical timer budgets before publishing a coordinator or authority read.
    #[tokio::test(start_paused = true)]
    async fn policy_requires_timer_and_scheduler_margin() {
        for millis in [0, 1, 20, 50, 99, 100, 250, 500, 1000, 1001] {
            let (host, _) = Host::new(
                ConnectionConfig::default(),
                Arc::new(crate::AllowAnonymous),
                Arc::new(super::super::FnHandler(|_, p, _| async {
                    HandlerOutcome::Payload(p)
                })),
            );
            let result = host.install_terminal_tcp(Policy {
                method: "/example.Authority/Retire".into(),
                payload: b"retired".to_vec(),
                authority: Arc::new(Fixture(Mutex::new(0))),
                read_timeout: Duration::from_millis(millis),
            });
            assert_eq!(
                result.is_ok(),
                (100..=1000).contains(&millis),
                "{millis} ms"
            );
            assert_eq!(host.terminal_coordinator().is_some(), result.is_ok());
            host.close().await;
        }
    }

    /// Idle freshness may exceed read_timeout while Active, but reservation tightens to read_timeout.
    #[tokio::test(start_paused = true)]
    async fn idle_freshness_extends_active_window_and_tightens_on_reserve() {
        for (idle_ms, ok) in [(199, false), (200, true), (30_000, true), (30_001, false)] {
            let (host, _) = Host::new(
                ConnectionConfig::default(),
                Arc::new(crate::AllowAnonymous),
                Arc::new(super::super::FnHandler(|_, p, _| async {
                    HandlerOutcome::Payload(p)
                })),
            );
            let result = host.install_terminal_methods_tcp(MethodPolicy {
                methods: [(
                    "/example.Authority/Retire".into(),
                    MethodReceipts::Fixed(b"retired".to_vec()),
                )]
                .into(),
                authority: Arc::new(Fixture(Mutex::new(0))),
                read_timeout: Duration::from_millis(200),
                idle_freshness: Some(Duration::from_millis(idle_ms)),
            });
            assert_eq!(result.is_ok(), ok, "idle_freshness {idle_ms} ms");
            host.close().await;
        }

        let (host, _) = Host::new(
            ConnectionConfig::default(),
            Arc::new(crate::AllowAnonymous),
            Arc::new(super::super::FnHandler(|_, p, _| async {
                HandlerOutcome::Payload(p)
            })),
        );
        let coordinator = host
            .install_terminal_methods_tcp(MethodPolicy {
                methods: [(
                    "/example.Authority/Retire".into(),
                    MethodReceipts::Fixed(b"retired".to_vec()),
                )]
                .into(),
                authority: Arc::new(Fixture(Mutex::new(0))),
                read_timeout: Duration::from_millis(200),
                idle_freshness: Some(Duration::from_millis(1200)),
            })
            .unwrap();
        assert_eq!(coordinator.read_timeout(), Duration::from_millis(200));
        assert_eq!(coordinator.idle_freshness(), Duration::from_millis(1200));
        coordinator.refresh().await.unwrap();
        tokio::time::advance(Duration::from_millis(500)).await;
        assert!(
            coordinator.ordinary_allowed(),
            "active freshness must use idle_freshness"
        );
        // Transition to Reserved immediately clamps fresh_until to <= now + read_timeout
        // even before perform()'s refresh runs, while keeping concurrent I/O alive at t=0.
        coordinator
            .reserve(
                "/example.Authority/Retire",
                1,
                1,
                coordinator.clock.now() + Duration::from_secs(2),
                7,
                (Principal::new("fixture"), Arc::from([])),
            )
            .unwrap();
        assert!(
            coordinator.raw_allowed(),
            "in-flight I/O must remain allowed immediately at reservation"
        );
        // Without calling refresh, advancing past read_timeout invalidates raw_allowed
        // even though idle_freshness still had 700 ms remaining.
        tokio::time::advance(Duration::from_millis(201)).await;
        assert!(
            !coordinator.raw_allowed(),
            "reserved freshness must tighten to read_timeout immediately on reserve"
        );
        host.close().await;

        // Also confirm a post-reservation refresh re-anchors freshness to read_timeout.
        let (host2, _) = Host::new(
            ConnectionConfig::default(),
            Arc::new(crate::AllowAnonymous),
            Arc::new(super::super::FnHandler(|_, p, _| async {
                HandlerOutcome::Payload(p)
            })),
        );
        let coordinator2 = host2
            .install_terminal_methods_tcp(MethodPolicy {
                methods: [(
                    "/example.Authority/Retire".into(),
                    MethodReceipts::Fixed(b"retired".to_vec()),
                )]
                .into(),
                authority: Arc::new(Fixture(Mutex::new(0))),
                read_timeout: Duration::from_millis(200),
                idle_freshness: Some(Duration::from_millis(1200)),
            })
            .unwrap();
        coordinator2.refresh().await.unwrap();
        tokio::time::advance(Duration::from_millis(500)).await;
        coordinator2
            .reserve(
                "/example.Authority/Retire",
                1,
                1,
                coordinator2.clock.now() + Duration::from_secs(2),
                7,
                (Principal::new("fixture"), Arc::from([])),
            )
            .unwrap();
        coordinator2.refresh().await.unwrap();
        tokio::time::advance(Duration::from_millis(201)).await;
        assert!(
            !coordinator2.raw_allowed(),
            "post-reservation refresh freshness must be bounded by read_timeout"
        );
        host2.close().await;
    }
    /// Select active, owned, denied, unknown, or changed-revision evidence in memory.
    struct Fixture(Mutex<usize>);
    impl Authority for Fixture {
        /// Return the selected evidence mode with the supplied reservation owner.
        fn observe(&self, claim: Option<Transition>) -> BoxFuture<'_, Observation> {
            Box::pin(async move {
                match *self.0.lock().unwrap() {
                    0 => Observation::Active { revision: 7 },
                    mode @ (1 | 5 | 6 | 7 | 8) => match claim {
                        Some(c) => Observation::OwnedCommitted {
                            reservation: c.reservation,
                            expected_revision: 7,
                            revision: match mode {
                                5 => 11,
                                6 => 12,
                                7 => 7,
                                8 => 6,
                                _ => 8,
                            },
                        },
                        None => Observation::HardDenied,
                    },
                    2 => Observation::HardDenied,
                    _ => Observation::Unknown,
                }
            })
        }
        /// Leave evidence under explicit test control rather than mutating it.
        fn commit(&self, _: Transition, _: ExecutionLease) -> BoxFuture<'_, ()> {
            Box::pin(async {})
        }
    }
    /// Install a fresh coordinator without enabling an unsupported wire driver.
    async fn coordinator() -> (Arc<Host>, Arc<Coordinator>, Arc<Fixture>) {
        let (host, _rx) = Host::new(
            ConnectionConfig::default(),
            Arc::new(crate::AllowAnonymous),
            Arc::new(super::super::FnHandler(|_, p, _| async {
                HandlerOutcome::Payload(p)
            })),
        );
        let authority = Arc::new(Fixture(Mutex::new(0)));
        let c = host
            .install_terminal_tcp(Policy {
                method: "/example.Authority/Retire".into(),
                payload: b"retired".to_vec(),
                authority: authority.clone(),
                read_timeout: Duration::from_millis(100),
            })
            .unwrap();
        c.refresh().await.unwrap();
        (host, c, authority)
    }
    /// Reserve the fixture's fixed call with a deadline in the coordinator's domain.
    fn reserve(c: &Coordinator, seconds: u64) -> Result<(), Refused> {
        c.reserve(
            "/example.Authority/Retire",
            123,
            1,
            c.clock.now() + Duration::from_secs(seconds),
            7,
            (Principal::new("fixture"), Arc::from([])),
        )
    }
    /// Model the authority callback returning before the required final read.
    async fn confirm_commit(c: &Coordinator) -> Result<(), Refused> {
        assert!(c.state.lock().unwrap().phase == Phase::Reserved);
        c.state.lock().unwrap().phase = Phase::Committing;
        c.read_evidence(true).await
    }
    /// Reservation and teardown share the original non-renewable five-second cap.
    #[tokio::test(start_paused = true)]
    async fn original_five_second_budget_and_teardown_tail_cannot_renew() {
        let (host, c, _) = coordinator().await;
        let start = c.clock.now();
        reserve(&c, 20).unwrap();
        assert_eq!(c.deadline(), Some(start + Duration::from_secs(5)));
        assert_eq!(c.cutoff(), Some(start + Duration::from_millis(4750)));
        assert_eq!(reserve(&c, 20), Err(Refused::Unavailable));
        tokio::time::advance(Duration::from_millis(4750)).await;
        assert!(!c.raw_allowed());
        host.close().await;
    }
    /// A short RPC deadline either refuses preflight or wins over the global cap.
    #[tokio::test(start_paused = true)]
    async fn request_deadline_wins_and_short_budget_refuses_preflight() {
        let (host, c, _) = coordinator().await;
        let start = c.clock.now();
        assert_eq!(
            c.reserve(
                "/example.Authority/Retire",
                1,
                1,
                start + Duration::from_millis(200),
                7,
                (Principal::new("fixture"), Arc::from([]))
            ),
            Err(Refused::Unavailable)
        );
        assert!(c.ordinary_allowed());
        reserve(&c, 1).unwrap();
        assert_eq!(c.deadline(), Some(start + Duration::from_secs(1)));
        assert_eq!(c.cutoff(), Some(start + Duration::from_millis(750)));
        host.close().await;
    }
    /// Equal public request IDs on different hosts never share an operation owner.
    #[tokio::test]
    async fn owned_evidence_is_exact_private_reservation_not_public_request_id() {
        let (h1, c1, a1) = coordinator().await;
        let (h2, c2, _) = coordinator().await;
        reserve(&c1, 2).unwrap();
        reserve(&c2, 2).unwrap();
        let first = c1.state.lock().unwrap().claim.clone().unwrap().reservation;
        let second = c2.state.lock().unwrap().claim.clone().unwrap().reservation;
        assert!(
            first != second,
            "same public ID on another host has no ownership"
        );
        *a1.0.lock().unwrap() = 1;
        confirm_commit(&c1).await.unwrap();
        assert!(c2.state.lock().unwrap().phase == Phase::Reserved);
        h1.close().await;
        h2.close().await;
    }
    /// Later owned proof cannot clear denial, uncertainty, or clock discontinuity.
    #[tokio::test]
    async fn hard_denial_unknown_and_clock_loss_are_sticky() {
        for failure in [2, 3, 4] {
            let (host, c, a) = coordinator().await;
            reserve(&c, 2).unwrap();
            if failure == 4 {
                c.clock.invalidate();
            } else {
                *a.0.lock().unwrap() = failure;
            }
            assert!(c.refresh().await.is_err());
            *a.0.lock().unwrap() = 1;
            assert!(c.refresh().await.is_err());
            assert!(!c.raw_allowed());
            host.close().await;
        }
    }
    /// Cancellation selection wins over a later successful commit observation.
    #[tokio::test]
    async fn cancelled_selection_is_not_replaced_by_late_commit() {
        let (host, c, a) = coordinator().await;
        reserve(&c, 2).unwrap();
        c.select(
            123,
            &HandlerOutcome::error(ErrorCode::Cancelled, "cancelled"),
        );
        *a.0.lock().unwrap() = 1;
        assert!(c.refresh().await.is_err());
        c.select(123, &HandlerOutcome::Payload(b"retired".to_vec()));
        assert!(!c.raw_allowed());
        host.close().await;
    }
    /// Only one exact frame can consume a grant, retaining its output charge.
    #[tokio::test]
    async fn typed_output_is_single_use_and_wrong_bytes_never_consume() {
        let (host, c, a) = coordinator().await;
        reserve(&c, 2).unwrap();
        *a.0.lock().unwrap() = 1;
        confirm_commit(&c).await.unwrap();
        c.select(123, &HandlerOutcome::Payload(b"retired".to_vec()));
        let bytes = c.state.lock().unwrap().final_bytes().unwrap().to_vec();
        let budget = ExecutionBudget::new(2);
        let reservation = c.state.lock().unwrap().claim.clone().unwrap().reservation;
        let output = TerminalOutput {
            bytes,
            reservation,
            _charge: budget.try_acquire().unwrap(),
        };
        assert_eq!(budget.in_use(), 1);
        c.consume(&output).unwrap();
        assert_eq!(c.consume(&output), Err(Refused::Unavailable));
        drop(output);
        assert_eq!(budget.in_use(), 0);
        host.close().await;
        let (host, c, a) = coordinator().await;
        reserve(&c, 2).unwrap();
        *a.0.lock().unwrap() = 1;
        confirm_commit(&c).await.unwrap();
        c.select(123, &HandlerOutcome::Payload(b"retired".to_vec()));
        let wrong = TerminalOutput {
            bytes: b"wrong".to_vec(),
            reservation: c.state.lock().unwrap().claim.clone().unwrap().reservation,
            _charge: budget.try_acquire().unwrap(),
        };
        assert_eq!(c.consume(&wrong), Err(Refused::Unavailable));
        host.close().await;
    }
    /// Published denial prevents the very first carrier poll after success selection.
    #[tokio::test]
    async fn fresh_denial_after_selection_wins_before_first_raw_poll() {
        let (host, c, a) = coordinator().await;
        reserve(&c, 2).unwrap();
        *a.0.lock().unwrap() = 1;
        confirm_commit(&c).await.unwrap();
        c.select(123, &HandlerOutcome::Payload(b"retired".to_vec()));
        let output = {
            let s = c.state.lock().unwrap();
            TerminalOutput {
                bytes: s.final_bytes().unwrap().to_vec(),
                reservation: s.claim.clone().unwrap().reservation,
                _charge: ExecutionBudget::new(1).try_acquire().unwrap(),
            }
        };
        *a.0.lock().unwrap() = 2;
        assert!(c.refresh().await.is_err());
        let mut first = true;
        assert!(c
            .with_receipt_io(&output, &mut first, || panic!("denied handoff"))
            .is_none());
        host.close().await;
    }

    /// Late wire cancellation preserves selection, but explicit close still denies I/O.
    #[tokio::test]
    async fn late_wire_cancel_and_internal_selection_token_do_not_abort_selected_receipt() {
        let (host, c, a) = coordinator().await;
        reserve(&c, 2).unwrap();
        *a.0.lock().unwrap() = 1;
        confirm_commit(&c).await.unwrap();
        let cancel = crate::CancelToken::new();
        let (selected, result) = oneshot::channel();
        host.calls.lock().unwrap().pending.insert(
            123,
            PendingCall {
                deadline: c.clock.now() + Duration::from_secs(2),
                cancel: cancel.clone(),
                selected,
            },
        );
        host.calls
            .lock()
            .unwrap()
            .select(123, HandlerOutcome::Payload(b"retired".to_vec()));
        assert!(
            cancel.is_cancelled(),
            "existing internal selection cancellation still occurs"
        );
        assert!(matches!(result.await.unwrap(), HandlerOutcome::Payload(_)));
        host.on_cancel(123).await;
        assert!(c.state.lock().unwrap().phase == Phase::Selected);
        assert!(c.raw_allowed());
        host.close().await;
        assert!(
            !c.raw_allowed(),
            "explicit host close always wins output eligibility"
        );
    }

    /// Identical result bytes do not transfer a grant between connection generations.
    #[tokio::test]
    async fn another_generation_cannot_consume_same_public_result_bytes() {
        let (h1, c1, a1) = coordinator().await;
        let (h2, c2, a2) = coordinator().await;
        reserve(&c1, 2).unwrap();
        reserve(&c2, 2).unwrap();
        *a1.0.lock().unwrap() = 1;
        *a2.0.lock().unwrap() = 1;
        confirm_commit(&c1).await.unwrap();
        confirm_commit(&c2).await.unwrap();
        c1.select(123, &HandlerOutcome::Payload(b"retired".to_vec()));
        c2.select(123, &HandlerOutcome::Payload(b"retired".to_vec()));
        let output = {
            let s = c1.state.lock().unwrap();
            TerminalOutput {
                bytes: s.final_bytes().unwrap().to_vec(),
                reservation: s.claim.clone().unwrap().reservation,
                _charge: ExecutionBudget::new(1).try_acquire().unwrap(),
            }
        };
        assert_eq!(c2.consume(&output), Err(Refused::Unavailable));
        h1.close().await;
        h2.close().await;
    }

    /// Exact freshness expiry is sticky even without an intervening I/O poll.
    #[tokio::test(start_paused = true)]
    async fn missed_authority_freshness_is_sticky_even_before_any_io_poll() {
        let (host, c, a) = coordinator().await;
        reserve(&c, 2).unwrap();
        tokio::time::advance(Duration::from_millis(100)).await;
        *a.0.lock().unwrap() = 1;
        assert!(
            c.refresh().await.is_err(),
            "late durable evidence cannot renew lapsed authority"
        );
        assert!(!c.raw_allowed());
        host.close().await;
    }

    /// Build exact selected output without another reservation or wire field.
    fn reserved_output(c: &Coordinator) -> TerminalOutput {
        let state = c.state.lock().unwrap();
        TerminalOutput {
            bytes: state.final_bytes().unwrap().to_vec(),
            reservation: state.claim.as_ref().unwrap().reservation.clone(),
            _charge: ExecutionBudget::new(1).try_acquire().unwrap(),
        }
    }

    /// Strictly newer, non-adjacent owned revisions permit one immutable receipt.
    #[tokio::test(start_paused = true)]
    async fn owned_revision_jump_7_to_11_allows_one_successful_receipt() {
        let (host, c, authority) = coordinator().await;
        reserve(&c, 2).unwrap();
        *authority.0.lock().unwrap() = 5;
        assert!(
            confirm_commit(&c).await.is_ok(),
            "a strictly newer owned revision need not be adjacent"
        );
        c.refresh().await.unwrap(); // Stable repeated proof while committed.
        c.select(123, &HandlerOutcome::Payload(b"retired".to_vec()));
        c.refresh().await.unwrap(); // Stable proof after selection.
        let output = reserved_output(&c);
        let mut first = true;
        assert_eq!(c.with_receipt_io(&output, &mut first, || 1), Some(1));
        c.refresh().await.unwrap(); // Stable proof during retained ciphertext I/O.
        assert_eq!(c.with_receipt_io(&output, &mut first, || 2), Some(2));
        assert_eq!(
            c.consume(&output),
            Err(Refused::Unavailable),
            "the revision jump grants no second use"
        );
        host.close().await;
    }

    /// Any change to the first owned revision aborts across all output phases.
    #[tokio::test(start_paused = true)]
    async fn owned_revision_change_11_to_12_same_owner_aborts_stickily_in_every_phase() {
        for phase in [Phase::Committed, Phase::Selected, Phase::Consumed] {
            let (host, c, authority) = coordinator().await;
            reserve(&c, 2).unwrap();
            *authority.0.lock().unwrap() = 5;
            confirm_commit(&c)
                .await
                .expect("initial owned revision 11 must be accepted");
            let output = reserved_output(&c);
            let mut first = true;
            if phase != Phase::Committed {
                c.select(123, &HandlerOutcome::Payload(b"retired".to_vec()));
            }
            if phase == Phase::Consumed {
                assert!(c.with_receipt_io(&output, &mut first, || ()).is_some());
            }
            *authority.0.lock().unwrap() = 6; // Same SDK owner/expected revision, different committed revision.
            assert_eq!(
                c.refresh().await,
                Err(Refused::Unavailable),
                "later revision 12 must not replace pinned revision 11"
            );
            *authority.0.lock().unwrap() = 5;
            assert!(
                c.refresh().await.is_err(),
                "returning to revision 11 cannot clear the abort"
            );
            c.select(123, &HandlerOutcome::Payload(b"retired".to_vec()));
            assert!(!c.raw_allowed());
            assert!(c
                .with_receipt_io(&output, &mut first, || panic!(
                    "aborted revision emitted bytes"
                ))
                .is_none());
            host.close().await;
        }
    }

    /// Owned evidence must advance beyond the conditionally replaced active revision.
    #[tokio::test(start_paused = true)]
    async fn owned_revision_equal_or_lower_than_expected_is_rejected() {
        for mode in [7, 8] {
            let (host, c, authority) = coordinator().await;
            reserve(&c, 2).unwrap();
            *authority.0.lock().unwrap() = mode;
            assert_eq!(confirm_commit(&c).await, Err(Refused::Unavailable));
            assert!(!c.raw_allowed());
            host.close().await;
        }
    }

    /// Exercise RequestContext preflight and the actual retained commit path:
    /// if an invalid revision were admitted, this fixture would record a commit.
    async fn invalid_expected_revision_preflight(expected: u64) {
        use std::sync::atomic::AtomicUsize;
        /// Record any accidental commit admitted by an invalid revision preflight.
        struct AuthorityFixture {
            expected: u64,
            committed: Mutex<Option<Transition>>,
            commits: AtomicUsize,
        }
        impl Authority for AuthorityFixture {
            /// Expose the requested revision and any accidentally recorded ownership.
            fn observe(&self, _: Option<Transition>) -> BoxFuture<'_, Observation> {
                Box::pin(async {
                    match self.committed.lock().unwrap().as_ref() {
                        None => Observation::Active {
                            revision: self.expected,
                        },
                        Some(c) => Observation::OwnedCommitted {
                            reservation: c.reservation.clone(),
                            expected_revision: self.expected,
                            revision: self.expected.saturating_add(1),
                        },
                    }
                })
            }
            /// Record and count mutation so preflight tests can detect admission.
            fn commit(&self, claim: Transition, _: ExecutionLease) -> BoxFuture<'_, ()> {
                Box::pin(async move {
                    *self.committed.lock().unwrap() = Some(claim);
                    self.commits.fetch_add(1, Ordering::SeqCst);
                })
            }
        }
        let (host, mut ordinary) = Host::new(
            ConnectionConfig::default(),
            Arc::new(crate::StaticToken::new(
                b"fixture".to_vec(),
                "fixture-principal",
            )),
            Arc::new(super::super::FnHandler(|_, p, _| async {
                HandlerOutcome::Payload(p)
            })),
        );
        let authority = Arc::new(AuthorityFixture {
            expected,
            committed: Mutex::new(None),
            commits: AtomicUsize::new(0),
        });
        let c = host
            .install_terminal_tcp(Policy {
                method: "/example.Authority/Retire".into(),
                payload: b"retired".to_vec(),
                authority: authority.clone(),
                read_timeout: Duration::from_millis(100),
            })
            .unwrap();
        c.refresh().await.unwrap();
        host.ingest(
            &Frame {
                version: 1,
                request_id: 0,
                body: Some(Body::Hello(syntra_core::proto::ClientHello {
                    min_version: 1,
                    max_version: 1,
                    credential: b"fixture".to_vec(),
                })),
            }
            .encode_to_vec(),
        )
        .await;
        ordinary.recv().await.unwrap();
        let deadline = c.clock.now() + Duration::from_secs(2);
        let (selected, _selection) = oneshot::channel();
        host.calls.lock().unwrap().pending.insert(
            123,
            PendingCall {
                deadline,
                cancel: crate::CancelToken::new(),
                selected,
            },
        );
        let (lease, _observer) = ExecutionLease::acquire(
            &host.execution,
            None,
            &Principal::new("fixture"),
            "/example.Authority/Retire",
            0,
        )
        .unwrap();
        let context = RequestContext::new(
            Arc::downgrade(&host),
            123,
            1,
            "/example.Authority/Retire".into(),
            deadline,
            c.clock.clone(),
        )
        .with_lease(lease);
        let mut commands = host.take_terminal_commands().unwrap();
        let mut retirement = Box::pin(context.retire(expected));
        let result = loop {
            tokio::select! {
                biased;
                result = &mut retirement => break result,
                command = commands.recv() => match command {
                    Some(DriverCommand::Barrier(ack)) => ack.send(()).unwrap(),
                    _ => panic!("invalid preflight reached terminal output"),
                }
            }
        };
        assert_eq!(
            authority.commits.load(Ordering::SeqCst),
            0,
            "invalid expected revision must never invoke the authority commit"
        );
        assert!(matches!(result, Err(Refused::Unavailable)));
        assert!(
            c.ordinary_allowed(),
            "invalid preflight must not reserve or fence"
        );
        assert!(c.state.lock().unwrap().claim.is_none());
        drop(retirement);
        drop(context);
        host.close().await;
    }

    /// Zero expected revision refuses before fencing or invoking commit.
    #[tokio::test(start_paused = true)]
    async fn expected_revision_zero_preflight_rejects_without_authority_commit() {
        invalid_expected_revision_preflight(0).await;
    }

    /// Exhausted expected revision refuses before fencing or invoking commit.
    #[tokio::test(start_paused = true)]
    async fn expected_revision_max_preflight_rejects_without_authority_commit() {
        invalid_expected_revision_preflight(u64::MAX).await;
    }

    /// Expired ordinary output fails before encryption can consume a nonce.
    #[tokio::test(start_paused = true)]
    async fn invalid_active_ordinary_start_aborts_without_consuming_a_nonce() {
        let (host, c, _) = coordinator().await;
        tokio::time::advance(Duration::from_millis(100)).await;
        assert_eq!(
            c.start_ordinary(|| panic!("invalid authority consumed a nonce")),
            Err::<Option<()>, _>(Refused::Unavailable)
        );
        assert!(
            c.state.lock().unwrap().phase == Phase::Aborted,
            "invalid Active authority must fail stickily, not suppress a frame"
        );
        host.close().await;
    }

    /// A valid reservation suppresses ordinary starts without poisoning its own grant.
    #[tokio::test(start_paused = true)]
    async fn valid_fenced_ordinary_start_does_not_consume_a_nonce_or_abort() {
        let (host, c, _) = coordinator().await;
        reserve(&c, 2).unwrap();
        assert_eq!(
            c.start_ordinary(|| panic!("fenced frame consumed a nonce")),
            Ok::<Option<()>, _>(None)
        );
        assert!(c.state.lock().unwrap().phase == Phase::Reserved);
        assert!(c.raw_allowed());
        host.close().await;
    }

    /// Hold each fresh read independently so queue wait and observation time can
    /// be advanced without scheduler races or wall-time sleeps.
    struct QueuedAuthority {
        calls: std::sync::atomic::AtomicUsize,
        release: tokio::sync::Semaphore,
        denied: std::sync::atomic::AtomicBool,
        /// Optional source-only suspension in the poll returning authority evidence.
        completion_advance: Mutex<Option<(Arc<SuspendSource>, u64)>>,
    }
    impl Authority for QueuedAuthority {
        /// Count each constructed read and hold its evidence behind a test permit.
        fn observe(&self, _: Option<Transition>) -> BoxFuture<'_, Observation> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                self.release.acquire().await.unwrap().forget();
                if let Some((source, millis)) = self.completion_advance.lock().unwrap().take() {
                    source.0.store(millis, Ordering::SeqCst);
                }
                if self.denied.load(Ordering::SeqCst) {
                    Observation::HardDenied
                } else {
                    Observation::Active { revision: 7 }
                }
            })
        }
        /// Reject mutation in tests concerned only with serialized authority reads.
        fn commit(&self, _: Transition, _: ExecutionLease) -> BoxFuture<'_, ()> {
            panic!("refresh tests never commit")
        }
    }
    /// Initialize one successful read before independently controlling queued reads.
    async fn queued_coordinator() -> (Arc<Host>, Arc<Coordinator>, Arc<QueuedAuthority>) {
        queued_coordinator_with_clock(ElapsedClock::lifecycle_driven()).await
    }
    /// Bind serialized authority reads to an explicitly selected elapsed domain.
    async fn queued_coordinator_with_clock(
        clock: ElapsedClock,
    ) -> (Arc<Host>, Arc<Coordinator>, Arc<QueuedAuthority>) {
        let (host, _) = Host::try_new_with_clock(
            ConnectionConfig::default(),
            Arc::new(crate::AllowAnonymous),
            Arc::new(super::super::FnHandler(|_, p, _| async {
                HandlerOutcome::Payload(p)
            })),
            clock,
        )
        .unwrap();
        let authority = Arc::new(QueuedAuthority {
            calls: std::sync::atomic::AtomicUsize::new(0),
            release: tokio::sync::Semaphore::new(1),
            denied: std::sync::atomic::AtomicBool::new(false),
            completion_advance: Mutex::new(None),
        });
        let c = host
            .install_terminal_tcp(Policy {
                method: "/example.Authority/Retire".into(),
                payload: b"retired".to_vec(),
                authority: authority.clone(),
                read_timeout: Duration::from_millis(100),
            })
            .unwrap();
        c.refresh().await.unwrap();
        (host, c, authority)
    }

    /// Drive suspend-inclusive time independently of Tokio's paused scheduler.
    struct SuspendSource(std::sync::atomic::AtomicU64);
    impl crate::elapsed::ElapsedSource for SuspendSource {
        /// Return trusted process-local milliseconds without waking the executor.
        fn elapsed(&self) -> Option<Duration> {
            Some(Duration::from_millis(self.0.load(Ordering::SeqCst)))
        }
    }

    /// Source-only expiry bounds queued and in-flight reads, without timer wakeups
    /// or late active evidence renewing freshness/operation eligibility.
    #[tokio::test(start_paused = true)]
    async fn suspended_authority_reads_keep_original_freshness_and_operation_cutoffs() {
        for reserved in [false, true] {
            for queued in [false, true] {
                let source = Arc::new(SuspendSource(std::sync::atomic::AtomicU64::new(0)));
                let clock = ElapsedClock::with_source(source.clone());
                let scheduled = tokio::time::Instant::now();
                let (host, c, authority) = queued_coordinator_with_clock(clock.clone()).await;
                let origin = clock.now();
                let expires = if reserved {
                    reserve(&c, 1).unwrap();
                    // Keep authority fresh past C=t750, so only the immutable
                    // operation cutoff can defeat the final observation.
                    for millis in (80..=720).step_by(80) {
                        source.0.store(millis, Ordering::SeqCst);
                        authority.release.add_permits(1);
                        c.refresh().await.unwrap();
                    }
                    assert_eq!(c.cutoff(), Some(origin + Duration::from_millis(750)));
                    assert_eq!(
                        c.state.lock().unwrap().fresh_until,
                        Some(origin + Duration::from_millis(820))
                    );
                    750
                } else {
                    100
                };
                let fresh_until = c.state.lock().unwrap().fresh_until;
                let reads = authority.calls.load(Ordering::SeqCst);
                let lock = if queued {
                    Some(c.reads.lock().await)
                } else {
                    None
                };
                let mut refresh = Box::pin(c.refresh());
                assert!(futures_util::poll!(&mut refresh).is_pending());
                assert_eq!(
                    authority.calls.load(Ordering::SeqCst),
                    reads + usize::from(!queued)
                );
                if queued {
                    source.0.store(expires, Ordering::SeqCst);
                } else {
                    // Return Ready in the same poll that crosses the bound;
                    // timer priority alone cannot detect this late evidence.
                    *authority.completion_advance.lock().unwrap() = Some((source.clone(), expires));
                }
                drop(lock);
                authority.release.add_permits(1);
                assert_eq!(refresh.await, Err(Refused::Unavailable));
                assert_eq!(c.state.lock().unwrap().fresh_until, fresh_until);
                assert!(!c.raw_allowed());
                assert_eq!(c.refresh().await, Err(Refused::Unavailable));
                assert_eq!(
                    authority.calls.load(Ordering::SeqCst),
                    reads + usize::from(!queued),
                    "expiry must prevent constructing any replacement authority read"
                );
                assert_eq!(tokio::time::Instant::now(), scheduled);
                host.close().await;
            }
        }
    }

    /// Queue wait never substitutes for the actual serialized observation start.
    #[tokio::test(start_paused = true)]
    async fn queued_refresh_uses_current_freshness_and_its_actual_read_start() {
        let (host, c, authority) = queued_coordinator().await;
        let origin = c.clock.now();
        tokio::time::advance(Duration::from_millis(20)).await;
        let mut first = Box::pin(c.refresh());
        assert!(futures_util::poll!(&mut first).is_pending());
        tokio::time::advance(Duration::from_millis(10)).await;
        let mut second = Box::pin(c.refresh());
        assert!(futures_util::poll!(&mut second).is_pending());
        assert_eq!(authority.calls.load(Ordering::SeqCst), 2);
        tokio::time::advance(Duration::from_millis(30)).await;
        authority.release.add_permits(1);
        first.await.unwrap(); // t=60, current freshness is now t=120.
        assert!(futures_util::poll!(&mut second).is_pending());
        assert_eq!(authority.calls.load(Ordering::SeqCst), 3);
        tokio::time::advance(Duration::from_millis(45)).await;
        authority.release.add_permits(1);
        assert_eq!(
            second.await,
            Ok(()),
            "t=105 is after the queued call's old t=100 deadline, before current t=120"
        );
        assert_eq!(
            c.state.lock().unwrap().fresh_until,
            Some(origin + Duration::from_millis(160)),
            "freshness starts at actual observation t=60, not queue entry t=30"
        );
        host.close().await;
    }

    /// Expiry during serialization wait prevents even constructing a fresh read.
    #[tokio::test(start_paused = true)]
    async fn queued_refresh_rechecks_expiry_before_constructing_an_authority_read() {
        let (host, c, authority) = queued_coordinator().await;
        let lock = c.reads.lock().await;
        let mut queued = Box::pin(c.refresh());
        assert!(futures_util::poll!(&mut queued).is_pending());
        tokio::time::advance(Duration::from_millis(100)).await;
        drop(lock);
        assert_eq!(queued.await, Err(Refused::Unavailable));
        authority.release.add_permits(1);
        assert_eq!(c.refresh().await, Err(Refused::Unavailable));
        assert_eq!(authority.calls.load(Ordering::SeqCst), 1);
        host.close().await;
    }

    /// Completion at the exact current freshness deadline cannot renew evidence.
    #[tokio::test(start_paused = true)]
    async fn queued_refresh_cannot_renew_at_current_freshness_deadline() {
        let (host, c, authority) = queued_coordinator().await;
        tokio::time::advance(Duration::from_millis(20)).await;
        let mut first = Box::pin(c.refresh());
        assert!(futures_util::poll!(&mut first).is_pending());
        tokio::time::advance(Duration::from_millis(10)).await;
        let mut second = Box::pin(c.refresh());
        assert!(futures_util::poll!(&mut second).is_pending());
        tokio::time::advance(Duration::from_millis(30)).await;
        authority.release.add_permits(1);
        first.await.unwrap();
        let current = c.state.lock().unwrap().fresh_until;
        assert!(futures_util::poll!(&mut second).is_pending());
        tokio::time::advance(Duration::from_millis(60)).await; // t=120 exact tie.
        authority.release.add_permits(1);
        assert_eq!(second.await, Err(Refused::Unavailable));
        assert_eq!(c.state.lock().unwrap().fresh_until, current);
        assert_eq!(c.refresh().await, Err(Refused::Unavailable));
        assert_eq!(authority.calls.load(Ordering::SeqCst), 3);
        host.close().await;
    }

    /// A queued observer cannot overtake denial or construct a replacement read.
    #[tokio::test(start_paused = true)]
    async fn denial_before_queued_acquisition_cannot_start_a_read_or_renew() {
        let (host, c, authority) = queued_coordinator().await;
        let until = c.state.lock().unwrap().fresh_until;
        let mut first = Box::pin(c.refresh());
        assert!(futures_util::poll!(&mut first).is_pending());
        let mut second = Box::pin(c.refresh());
        assert!(futures_util::poll!(&mut second).is_pending());
        authority.denied.store(true, Ordering::SeqCst);
        authority.release.add_permits(1);
        assert_eq!(first.await, Err(Refused::Unavailable));
        authority.denied.store(false, Ordering::SeqCst);
        authority.release.add_permits(1);
        assert_eq!(second.await, Err(Refused::Unavailable));
        assert_eq!(
            authority.calls.load(Ordering::SeqCst),
            2,
            "queued caller must reject denial before even constructing observe"
        );
        assert_eq!(c.state.lock().unwrap().fresh_until, until);
        host.close().await;
    }

    /// Both initial queue wait and late observation remain bounded and fail sticky.
    #[tokio::test(start_paused = true)]
    async fn queued_refresh_preserves_initial_wait_bound_and_late_success_is_sticky() {
        let (host, c, authority) = queued_coordinator().await;
        let mut first = Box::pin(c.refresh());
        assert!(futures_util::poll!(&mut first).is_pending());
        let mut second = Box::pin(c.refresh());
        assert!(futures_util::poll!(&mut second).is_pending());
        tokio::time::advance(Duration::from_millis(100)).await;
        assert_eq!(second.await, Err(Refused::Unavailable));
        authority.release.add_permits(1);
        assert_eq!(first.await, Err(Refused::Unavailable));
        assert!(!c.raw_allowed());
        assert_eq!(authority.calls.load(Ordering::SeqCst), 2);
        host.close().await;
    }
}
