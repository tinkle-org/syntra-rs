//! Blocking foreign-language adapter over protected TCP and the shared runtime.

mod client;
mod host;
mod request_policy;
#[cfg(test)]
mod tests;

use std::{
    future::Future,
    sync::{Arc, OnceLock},
    time::Duration,
};
use syntra_core::{secure_channel, ErrorCode, SyntraError};
use syntra_net::pump;
use syntra_runtime::{elapsed::ElapsedClock, CancelToken};
use tokio::runtime::{Handle, Runtime};
use zeroize::Zeroizing;

const CLOSE_GRACE: Duration = Duration::from_secs(5);

/// Local failure categories are separate from genuine remote RPC errors.
#[derive(Debug, Clone, thiserror::Error, uniffi::Error)]
pub enum TransportError {
    #[error("invalid transport configuration or argument")]
    InvalidArgument,
    #[error("authentication rejected")]
    Authentication,
    #[error("local protocol failure ({code})")]
    Protocol { code: i32 },
    #[error("remote RPC failure ({code}): {message}")]
    RemoteRpc {
        code: i32,
        raw_code: Option<i32>,
        message: String,
    },
    #[error("deadline exceeded")]
    DeadlineExceeded,
    #[error("cancelled")]
    Cancelled,
    #[error("resource exhausted")]
    ResourceExhausted,
    #[error("transport unavailable")]
    Unavailable,
    #[error("transport closed")]
    Closed,
    #[error("shutdown incomplete; retry close to join")]
    ShutdownIncomplete,
    #[error("native transport failed")]
    Internal,
}

impl From<pump::Error> for TransportError {
    fn from(error: pump::Error) -> Self {
        match error {
            pump::Error::Configuration => Self::InvalidArgument,
            pump::Error::Timeout => Self::DeadlineExceeded,
            pump::Error::Authentication => Self::Authentication,
            pump::Error::Channel(error) => match error {
                secure_channel::Error::Authentication => Self::Authentication,
                secure_channel::Error::Invalid => Self::Protocol {
                    code: ErrorCode::FailedPrecondition.as_i32(),
                },
                secure_channel::Error::Entropy => Self::Internal,
                secure_channel::Error::Limit => Self::ResourceExhausted,
                secure_channel::Error::Closed => Self::Closed,
            },
            pump::Error::LocalProtocol(
                ErrorCode::Unauthenticated | ErrorCode::PermissionDenied,
            ) => Self::Authentication,
            pump::Error::LocalProtocol(code) => Self::Protocol {
                code: code.as_i32(),
            },
            pump::Error::Runtime | pump::Error::Framing => Self::Protocol {
                code: ErrorCode::FailedPrecondition.as_i32(),
            },
            pump::Error::Io(_) => Self::Unavailable,
            pump::Error::Closed => Self::Closed,
        }
    }
}

impl From<SyntraError> for TransportError {
    fn from(error: SyntraError) -> Self {
        match error {
            SyntraError::Rpc {
                code,
                raw_code,
                message,
            } => Self::RemoteRpc {
                code: code.as_i32(),
                raw_code,
                message,
            },
            SyntraError::Handshake { code, .. } | SyntraError::Protocol { code, .. } => {
                Self::Protocol {
                    code: code.as_i32(),
                }
            }
            SyntraError::Unavailable(_) | SyntraError::Transport(_) => Self::Unavailable,
            SyntraError::DeadlineExceeded(_) => Self::DeadlineExceeded,
            SyntraError::Cancelled(_) => Self::Cancelled,
            SyntraError::ResourceExhausted(_) => Self::ResourceExhausted,
            SyntraError::Closed(_) => Self::Closed,
        }
    }
}

/// A failed or unexpectedly unwound foreign callback; diagnostics never cross to peers.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum CallbackError {
    #[error("callback failed")]
    Failed,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for CallbackError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed
    }
}

/// Explicit cancellation, usable from another goroutine even before an operation starts.
/// Allocate one per operation unless shared cancellation is intentional.
#[derive(uniffi::Object)]
pub struct Cancellation(CancelToken);

#[uniffi::export]
impl Cancellation {
    /// Create an initially live cancellation handle.
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self(CancelToken::new()))
    }

    /// Signal cancellation. This does not join work or roll back application effects.
    pub fn cancel(&self) {
        self.0.cancel();
    }
}

/// The only two provisionable secure-channel modes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, uniffi::Enum)]
pub enum ChannelMode {
    Bootstrap,
    Returning,
}

impl From<ChannelMode> for secure_channel::Mode {
    fn from(mode: ChannelMode) -> Self {
        match mode {
            ChannelMode::Bootstrap => Self::Bootstrap,
            ChannelMode::Returning => Self::Returning,
        }
    }
}

impl From<secure_channel::Mode> for ChannelMode {
    fn from(mode: secure_channel::Mode) -> Self {
        match mode {
            secure_channel::Mode::Bootstrap => Self::Bootstrap,
            secure_channel::Mode::Returning => Self::Returning,
        }
    }
}

fn secret(bytes: Vec<u8>) -> Result<secure_channel::Secret32, TransportError> {
    let bytes = Zeroizing::new(bytes);
    let key: &[u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| TransportError::InvalidArgument)?;
    if key == &[0; 32] {
        return Err(TransportError::InvalidArgument);
    }
    Ok(secure_channel::Secret32::from_borrowed(key))
}

fn executor() -> Result<&'static Runtime, TransportError> {
    static EXECUTOR: OnceLock<Result<Runtime, TransportError>> = OnceLock::new();
    EXECUTOR
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                // A single host-policy listener can cap callback_slots at 1024;
                // headroom to 2048 lets multiple listeners and unthrottled
                // revocation, terminal observe/commit, binding_active, and
                // on_peer_closed jobs run without starving behind full handlers.
                .max_blocking_threads(2048)
                .build()
                .map_err(|_| TransportError::Internal)
        })
        .as_ref()
        .map_err(Clone::clone)
}

pub(super) fn executor_handle() -> Result<Handle, TransportError> {
    executor().map(|rt| rt.handle().clone())
}

fn blocking<T>(work: impl Future<Output = Result<T, TransportError>>) -> Result<T, TransportError> {
    // In particular, do not let a callback synchronously wait on its own owner.
    if Handle::try_current().is_ok() {
        return Err(TransportError::InvalidArgument);
    }
    executor()?.block_on(work)
}

fn elapsed_wait(ms: u32, max: Duration) -> Result<Duration, TransportError> {
    let wait = Duration::from_millis(ms.into());
    if wait.is_zero() || wait > max {
        return Err(TransportError::InvalidArgument);
    }
    Ok(wait)
}

/// Cancel a wait without losing an already consumed value. Only use for waits
/// whose futures are safe to drop; RPC uses the native cancellation path instead.
async fn bounded_wait<T>(
    wait: Duration,
    cancel: &CancelToken,
    work: impl Future<Output = T>,
) -> Result<T, TransportError> {
    let clock = ElapsedClock::new();
    let limit = clock
        .deadline_after(wait)
        .map_err(|_| TransportError::DeadlineExceeded)?;
    tokio::select! {
        biased;
        _ = limit.expired() => Err(TransportError::DeadlineExceeded),
        _ = cancel.cancelled() => Err(TransportError::Cancelled),
        value = work => Ok(value),
    }
}
