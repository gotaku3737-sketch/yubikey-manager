//! Error types and deterministic exit codes for `ykman-rotate`.

use thiserror::Error;

/// Unified error type mapped to deterministic CLI exit codes.
#[derive(Debug, Error)]
pub enum RotateError {
    /// Hardware session or smartcard/FIDO/OATH APDU failure.
    #[error("Hardware error: {0}")]
    Hardware(String),

    /// Filesystem or stream I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Persistent state file is missing expected structure or contains invalid JSON.
    #[error("Corrupt rotation state: {0}")]
    StateCorrupt(String),

    /// OS keyring or encrypted secret storage failure.
    #[error("Keyring error: {0}")]
    Keyring(String),

    /// Invalid CLI arguments or conflicting options.
    #[error("Usage error: {0}")]
    Usage(String),

    /// Required input is missing in `--non-interactive` mode.
    #[error("Missing required input: {0}")]
    MissingInput(String),

    /// Safety guard blocked an operation (e.g. low retries or irreversible overwrite).
    #[error("Safety guard blocked: {0}")]
    SafetyGuardBlocked(String),

    /// Requested rotation cannot be rolled back or rollback payload is missing.
    #[error("Rollback unavailable: {0}")]
    RollbackUnavailable(String),
}

impl RotateError {
    /// Returns the deterministic CLI exit code for this error.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Hardware(_) | Self::Io(_) | Self::StateCorrupt(_) | Self::Keyring(_) => 1,
            Self::Usage(_) | Self::MissingInput(_) => 2,
            Self::SafetyGuardBlocked(_) => 3,
            Self::RollbackUnavailable(_) => 4,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exit_codes_match_spec() {
        assert_eq!(RotateError::Hardware("apdu".into()).exit_code(), 1);
        assert_eq!(
            RotateError::Io(std::io::Error::other("disk")).exit_code(),
            1
        );
        assert_eq!(RotateError::StateCorrupt("bad json".into()).exit_code(), 1);
        assert_eq!(RotateError::Keyring("locked".into()).exit_code(), 1);

        assert_eq!(RotateError::Usage("bad flag".into()).exit_code(), 2);
        assert_eq!(
            RotateError::MissingInput("pin required".into()).exit_code(),
            2
        );

        assert_eq!(
            RotateError::SafetyGuardBlocked("1 retry left".into()).exit_code(),
            3
        );
        assert_eq!(
            RotateError::RollbackUnavailable("no payload".into()).exit_code(),
            4
        );
    }
}
