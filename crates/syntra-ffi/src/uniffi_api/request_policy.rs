//! Opt-in foreign request policy over the native deadline and terminal writer.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use futures_util::future::BoxFuture;
use syntra_net::pump::PolicyJobs;
use syntra_runtime::{elapsed::ElapsedDeadline, host::terminal, ExecutionLease};
use tokio_util::sync::CancellationToken;

use super::{
    host::{BoundPeer, VerifiedChannel, WorkContext},
    CallbackError, TransportError,
};

/// Canonical outer method and its predeclared non-sensitive success payloads.
#[derive(uniffi::Record)]
pub struct TerminalMethod {
    pub method: String,
    /// One to eight entries, selected by one-based durable evidence.
    pub payloads: Vec<Vec<u8>>,
}

/// Opt-in routes; does not authorize any call. Empty lists disable the hooks.
#[derive(uniffi::Record)]
pub struct TcpRequestPolicy {
    /// Exact outer method names whose opaque payload may select a shorter cap.
    pub budget_methods: Vec<String>,
    /// Returning only. Terminal and ordinary calls still need host authorization.
    pub terminal_methods: Vec<TerminalMethod>,
}

/// Read-only preparation for a terminal-configured outer method.
#[derive(uniffi::Enum)]
pub enum TerminalDecision {
    /// This is not a retirement request (for example, a multiplexed application method).
    PassThrough,
    /// Reject this call; the ordinary handler will not run.
    Reject,
    /// Reject this call with a registered nonzero Syntra error code; the
    /// ordinary handler will not run. Invalid codes fail the RPC as INTERNAL.
    Error { code: i32, message: String },
    /// Bind this authority data to the initiating request. Only commit may mutate.
    Retire {
        expected_revision: u64,
        operation: Vec<u8>,
    },
}

/// Private claim issued by Rust, only for the trusted authority callback.
#[derive(uniffi::Record)]
pub struct TerminalClaim {
    pub reservation: Vec<u8>,
    pub expected_revision: u64,
    pub principal: String,
    pub method: String,
    /// Application data from preparation (at most 4096 bytes), never sent to the peer.
    pub operation: Vec<u8>,
}

impl From<&terminal::Transition> for TerminalClaim {
    fn from(claim: &terminal::Transition) -> Self {
        Self {
            reservation: claim.reservation.as_bytes().to_vec(),
            expected_revision: claim.expected_revision,
            principal: claim.principal.subject.clone(),
            method: claim.method.clone(),
            operation: claim.operation().to_vec(),
        }
    }
}

/// Fresh authority evidence, read independently of the commit callback's return.
#[derive(uniffi::Enum)]
pub enum TerminalEvidence {
    Active {
        revision: u64,
    },
    /// Exact persisted withdrawal; no reply is permitted yet.
    OwnedPending {
        reservation: Vec<u8>,
        expected_revision: u64,
        revision: u64,
    },
    /// Exact persisted withdrawal and outcome; the host selects predeclared bytes.
    OwnedOutcome {
        reservation: Vec<u8>,
        expected_revision: u64,
        revision: u64,
        outcome_id: u8,
    },
    HardDenied,
    Unknown,
}

/// Trusted, bounded policy callbacks. Honor the context, join delegated work
/// before returning, and never wait on blocking transport APIs from a callback.
#[uniffi::export(callback_interface)]
pub trait RequestPolicyCallbacks: Send + Sync {
    /// Pure, prompt classification. None preserves the incoming budget; zero expires.
    fn request_cap(
        &self,
        context: Arc<WorkContext>,
        peer: BoundPeer,
        method: String,
        payload: Vec<u8>,
    ) -> Result<Option<u32>, CallbackError>;

    /// Validate the opaque request and read the expected active revision. No mutations.
    fn prepare_terminal(
        &self,
        context: Arc<WorkContext>,
        peer: BoundPeer,
        method: String,
        payload: Vec<u8>,
    ) -> Result<TerminalDecision, CallbackError>;

    /// Fresh independent read, including before Ready and while idle. With any
    /// terminal policy this replaces binding_active for every Returning peer on
    /// the listener, even for ordinary traffic. Active must establish enrollment,
    /// scope, expiry and revocation; external or superseding denial is HardDenied.
    fn observe_terminal(
        &self,
        context: Arc<WorkContext>,
        channel: VerifiedChannel,
        claim: Option<TerminalClaim>,
    ) -> Result<TerminalEvidence, CallbackError>;

    /// Commit the exact conditional operation and persist private ownership.
    /// Called only after the writer is fenced. An error permits no terminal reply.
    fn commit_terminal(
        &self,
        context: Arc<WorkContext>,
        channel: VerifiedChannel,
        claim: TerminalClaim,
    ) -> Result<(), CallbackError>;
}

pub(super) struct RequestPolicy {
    pub(super) budget_methods: BTreeSet<String>,
    pub(super) terminal_methods: BTreeMap<String, terminal::MethodReceipts>,
    pub(super) callbacks: Arc<dyn RequestPolicyCallbacks>,
}

impl RequestPolicy {
    pub(super) fn new(
        config: TcpRequestPolicy,
        callbacks: Box<dyn RequestPolicyCallbacks>,
    ) -> Result<Self, TransportError> {
        let mut budget_methods = BTreeSet::new();
        let mut terminal_methods = BTreeMap::new();
        if config.budget_methods.len() > 256 || config.terminal_methods.len() > 256 {
            return Err(TransportError::InvalidArgument);
        }
        for method in config.budget_methods {
            if syntra_core::validate_method(&method).is_err() || !budget_methods.insert(method) {
                return Err(TransportError::InvalidArgument);
            }
        }
        for method in config.terminal_methods {
            if syntra_core::validate_method(&method.method).is_err()
                || !(1..=8).contains(&method.payloads.len())
                || method
                    .payloads
                    .iter()
                    .any(|payload| !terminal::receipt_payload_fits(payload))
                || terminal_methods
                    .insert(
                        method.method,
                        terminal::MethodReceipts::Outcomes(method.payloads),
                    )
                    .is_some()
            {
                return Err(TransportError::InvalidArgument);
            }
        }
        Ok(Self {
            budget_methods,
            terminal_methods,
            callbacks: callbacks.into(),
        })
    }
}

pub(super) struct ForeignAuthority {
    pub(super) callbacks: Arc<dyn RequestPolicyCallbacks>,
    pub(super) channel: VerifiedChannel,
    pub(super) jobs: Arc<PolicyJobs>,
    pub(super) stop: CancellationToken,
    pub(super) commit_failed: Arc<AtomicBool>,
}

impl ForeignAuthority {
    async fn read(
        &self,
        claim: Option<terminal::Transition>,
        budget: ElapsedDeadline,
    ) -> terminal::OutcomeEvidence {
        use terminal::{Observation, OutcomeEvidence, OwnedWithdrawal};
        let callbacks = self.callbacks.clone();
        let channel = self.channel.clone();
        let foreign_claim = claim.as_ref().map(TerminalClaim::from);
        let stop = self.stop.child_token();
        let _cancel_wait = stop.clone().drop_guard();
        let context = WorkContext::upstream(budget, stop, None);
        let Ok(job) = self.jobs.spawn(move || {
            if context.is_cancelled() {
                return Err(CallbackError::Failed);
            }
            callbacks.observe_terminal(context, channel, foreign_claim)
        }) else {
            return OutcomeEvidence::Binding(Observation::Unknown);
        };
        let Ok(Ok(evidence)) = job.await else {
            return OutcomeEvidence::Binding(Observation::Unknown);
        };
        let owned = |reservation: Vec<u8>, expected_revision, revision| {
            claim
                .as_ref()
                .filter(|claim| {
                    !self.commit_failed.load(Ordering::Acquire)
                        && reservation.as_slice() == claim.reservation.as_bytes()
                        && expected_revision == claim.expected_revision
                })
                .map(|claim| OwnedWithdrawal {
                    reservation: claim.reservation.clone(),
                    expected_revision,
                    revision,
                })
        };
        let unknown = || OutcomeEvidence::Binding(Observation::Unknown);
        match evidence {
            TerminalEvidence::Active { revision } if revision != 0 && revision != u64::MAX => {
                OutcomeEvidence::Binding(Observation::Active { revision })
            }
            TerminalEvidence::HardDenied => OutcomeEvidence::Binding(Observation::HardDenied),
            TerminalEvidence::OwnedPending {
                reservation,
                expected_revision,
                revision,
            } => owned(reservation, expected_revision, revision)
                .map_or_else(unknown, OutcomeEvidence::OwnedPending),
            TerminalEvidence::OwnedOutcome {
                reservation,
                expected_revision,
                revision,
                outcome_id,
            } => {
                owned(reservation, expected_revision, revision).map_or_else(unknown, |withdrawal| {
                    OutcomeEvidence::OwnedOutcome {
                        withdrawal,
                        outcome_id,
                    }
                })
            }
            _ => unknown(),
        }
    }
}

impl terminal::Authority for ForeignAuthority {
    fn observe(&self, _: Option<terminal::Transition>) -> BoxFuture<'_, terminal::Observation> {
        Box::pin(async { terminal::Observation::Unknown })
    }

    fn observe_with_budget(
        &self,
        claim: Option<terminal::Transition>,
        budget: ElapsedDeadline,
    ) -> BoxFuture<'_, terminal::Observation> {
        Box::pin(async move {
            match self.read(claim, budget).await {
                terminal::OutcomeEvidence::Binding(observation) => observation,
                _ => terminal::Observation::Unknown,
            }
        })
    }

    fn observe_outcome_with_budget(
        &self,
        claim: terminal::Transition,
        budget: ElapsedDeadline,
    ) -> BoxFuture<'_, terminal::OutcomeEvidence> {
        Box::pin(self.read(Some(claim), budget))
    }

    fn commit(&self, _: terminal::Transition, _: ExecutionLease) -> BoxFuture<'_, ()> {
        Box::pin(async {
            self.commit_failed.store(true, Ordering::Release);
        })
    }

    fn commit_with_start_gate(
        &self,
        claim: terminal::Transition,
        lease: ExecutionLease,
        budget: ElapsedDeadline,
        may_start: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let callbacks = self.callbacks.clone();
            let channel = self.channel.clone();
            let stop = self.stop.child_token();
            let _cancel_wait = stop.clone().drop_guard();
            let context = WorkContext::for_commit(budget, stop, may_start);
            let failed = self.commit_failed.clone();
            let job = self.jobs.spawn(move || {
                let _lease = lease;
                if context.is_cancelled()
                    || callbacks
                        .commit_terminal(context, channel, TerminalClaim::from(&claim))
                        .is_err()
                {
                    failed.store(true, Ordering::Release);
                }
            });
            if let Ok(job) = job {
                if job.await.is_ok() {
                    return;
                }
            }
            self.commit_failed.store(true, Ordering::Release);
        })
    }
}

/// Fixed wait for pure local request-cap classification, clamped to the RPC deadline.
pub(super) const CLASSIFIER_WAIT: Duration = Duration::from_millis(25);
