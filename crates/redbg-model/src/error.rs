//! The shared error type.
//!
//! Library crates return `RedbgError`; only the frontends and `xtask` use `anyhow`
//! (PLAN.md Phase 0). Every variant carries a stable machine-readable [`ErrorCode`] — the
//! CLI prints it in its JSON error envelope — and an optional `hint`, which the TUI shows
//! in the toast. An error a user cannot act on is only half-reported.

use std::fmt;
use std::path::PathBuf;

pub type Result<T, E = RedbgError> = std::result::Result<T, E>;

/// Stable error codes. These appear in `--json` output, so they are API: renaming one is a
/// breaking change to the `redbg.v1` schema.
#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The file could not be read, or does not exist.
    Io,
    /// The input is not a recognised object file, or is too damaged to load.
    BadFormat,
    /// The format is recognised but this build cannot handle it (architecture, variant).
    Unsupported,
    /// An address, symbol, or range did not resolve.
    NotFound,
    /// The caller asked for something contradictory.
    InvalidArgument,
    /// An external tool (Ghidra, binwalk, upx, …) is not installed or not configured.
    ExternalUnavailable,
    /// An external tool ran but failed.
    ExternalFailed,
    /// The operation was cancelled, or exceeded its timeout.
    Cancelled,
    /// Session store, cache, or configuration problem.
    Session,
    /// A resource limit designed to contain hostile input was hit (Law 7).
    LimitExceeded,
}

impl ErrorCode {
    /// Process exit status for this class of failure (PLAN.md Phase 5).
    pub const fn exit_status(self) -> i32 {
        match self {
            Self::InvalidArgument => 2,
            Self::Unsupported | Self::BadFormat => 3,
            Self::ExternalUnavailable => 4,
            Self::Cancelled => 5,
            _ => 1,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Io => "io",
            Self::BadFormat => "bad_format",
            Self::Unsupported => "unsupported",
            Self::NotFound => "not_found",
            Self::InvalidArgument => "invalid_argument",
            Self::ExternalUnavailable => "external_unavailable",
            Self::ExternalFailed => "external_failed",
            Self::Cancelled => "cancelled",
            Self::Session => "session",
            Self::LimitExceeded => "limit_exceeded",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The workspace error type.
#[derive(Debug)]
pub struct RedbgError {
    code: ErrorCode,
    message: String,
    hint: Option<String>,
    path: Option<PathBuf>,
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl RedbgError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
            path: None,
            source: None,
        }
    }

    /// Attach an actionable next step, e.g. "run `redbg doctor`".
    #[must_use]
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    #[must_use]
    pub fn with_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.path = Some(path.into());
        self
    }

    #[must_use]
    pub fn with_source(mut self, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.source = Some(Box::new(source));
        self
    }

    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }

    pub fn path(&self) -> Option<&std::path::Path> {
        self.path.as_deref()
    }

    pub const fn exit_status(&self) -> i32 {
        self.code.exit_status()
    }
}

impl fmt::Display for RedbgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)?;
        if let Some(path) = &self.path {
            write!(f, " ({})", path.display())?;
        }
        Ok(())
    }
}

impl std::error::Error for RedbgError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|s| &**s as &(dyn std::error::Error + 'static))
    }
}

impl From<std::io::Error> for RedbgError {
    fn from(e: std::io::Error) -> Self {
        let code = if e.kind() == std::io::ErrorKind::NotFound {
            ErrorCode::NotFound
        } else {
            ErrorCode::Io
        };
        Self::new(code, e.to_string()).with_source(e)
    }
}

/// Shorthand constructors. `err!(BadFormat, "…", hint = "…")`.
#[macro_export]
macro_rules! err {
    ($code:ident, $($arg:tt)*) => {
        $crate::error::RedbgError::new($crate::error::ErrorCode::$code, format!($($arg)*))
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_map_to_documented_exit_statuses() {
        assert_eq!(ErrorCode::InvalidArgument.exit_status(), 2);
        assert_eq!(ErrorCode::Unsupported.exit_status(), 3);
        assert_eq!(ErrorCode::ExternalUnavailable.exit_status(), 4);
        assert_eq!(ErrorCode::Cancelled.exit_status(), 5);
        assert_eq!(ErrorCode::Io.exit_status(), 1);
    }

    #[test]
    fn code_strings_are_stable_snake_case() {
        // These strings are part of the redbg.v1 JSON schema. Changing one is a breaking
        // change; this test exists so that it cannot happen by accident.
        assert_eq!(
            ErrorCode::ExternalUnavailable.as_str(),
            "external_unavailable"
        );
        assert_eq!(ErrorCode::BadFormat.as_str(), "bad_format");
        assert_eq!(
            serde_json::to_string(&ErrorCode::LimitExceeded).unwrap_or_default(),
            "\"limit_exceeded\""
        );
    }

    #[test]
    fn missing_file_maps_to_not_found() {
        let io = std::io::Error::new(std::io::ErrorKind::NotFound, "nope");
        let e = RedbgError::from(io);
        assert_eq!(e.code(), ErrorCode::NotFound);
    }

    #[test]
    fn display_includes_path_when_present() {
        let e = RedbgError::new(ErrorCode::Io, "cannot read").with_path("/tmp/x");
        assert_eq!(e.to_string(), "cannot read (/tmp/x)");
    }
}
