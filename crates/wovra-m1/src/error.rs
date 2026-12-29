use std::fmt;

macro_rules! codes {
    ($($variant:ident => $text:literal),+ $(,)?) => {
        /// Stable machine-readable failure codes. Every rejection crosses the RPC boundary
        /// as `<code>: <message>` so callers never have to parse prose.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum ErrorCode { $($variant),+ }

        impl ErrorCode {
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }
        }
    };
}

codes! {
    InvalidArgument => "ERR_INVALID_ARGUMENT",
    InvalidId => "ERR_INVALID_ID",
    NotFound => "ERR_NOT_FOUND",
    Internal => "ERR_INTERNAL",
    Storage => "ERR_STORAGE",
    Io => "ERR_IO",
    Json => "ERR_JSON",
    StateLocked => "ERR_STATE_LOCKED",
    StateDirUnsafe => "ERR_STATE_DIR_UNSAFE",
    SchemaUnsupported => "ERR_SCHEMA_UNSUPPORTED",

    ShellDisabled => "ERR_SANDBOX_SHELL_DISABLED",
    CommandDenied => "ERR_SANDBOX_COMMAND_DENIED",
    PathDenied => "ERR_SANDBOX_PATH_DENIED",
    LinkDenied => "ERR_SANDBOX_LINK_DENIED",
    SpecialFileDenied => "ERR_SANDBOX_SPECIAL_FILE",
    WriteDenied => "ERR_SANDBOX_WRITE_DENIED",
    PatternInvalid => "ERR_SANDBOX_PATTERN_INVALID",
    IsolationUnavailable => "ERR_ISOLATION_UNAVAILABLE",
    WorkspaceNotConfigured => "ERR_WORKSPACE_NOT_CONFIGURED",
    WorkspaceBindingMismatch => "ERR_WORKSPACE_BINDING_MISMATCH",
    WorkspaceRebindRequired => "ERR_WORKSPACE_REBIND_REQUIRED",
    RepoIdentityMismatch => "ERR_REPO_IDENTITY_MISMATCH",

    ProcessTimeout => "ERR_PROCESS_TIMEOUT",
    ProcessOutputLimit => "ERR_PROCESS_OUTPUT_LIMIT",
    ProcessCancelled => "ERR_PROCESS_CANCELLED",
    ProcessStream => "ERR_PROCESS_STREAM_INCOMPLETE",
    ProcessUnconfirmed => "ERR_PROCESS_UNCONFIRMED",

    InvalidGraph => "ERR_GRAPH_INVALID",
    GraphExists => "ERR_GRAPH_ALREADY_EXISTS",
    GraphNotReady => "ERR_GRAPH_NOT_READY",
    GraphMerged => "ERR_GRAPH_MERGED",
    GraphNotStartable => "ERR_GRAPH_NOT_STARTABLE",
    DepthExceeded => "ERR_GRAPH_DEPTH_EXCEEDED",
    VersionConflict => "ERR_VERSION_CONFLICT",
    StopTimeout => "ERR_ATTEMPT_STOP_TIMEOUT",
    UpstreamUnavailable => "ERR_UPSTREAM_UNAVAILABLE",
    VerifyFailed => "ERR_VERIFY_FAILED",
    VerifyConfigInvalid => "ERR_VERIFY_CONFIG_INVALID",
    BudgetExceeded => "ERR_BUDGET_EXCEEDED",
    BudgetOverflow => "ERR_BUDGET_OVERFLOW",
    PolicyDenied => "ERR_POLICY_DENIED",

    Git => "ERR_GIT",
    TargetBranchInvalid => "ERR_TARGET_BRANCH_INVALID",
    ApprovalBindingMismatch => "ERR_APPROVAL_BINDING_MISMATCH",
    ComboTestRequired => "ERR_COMBO_TEST_REQUIRED",
    DiffIncomplete => "ERR_DIFF_INCOMPLETE",
    MergeIndeterminate => "ERR_MERGE_INDETERMINATE",

    MemoryUnauthorized => "ERR_MEMORY_UNAUTHORIZED",
    MemorySourceUntrusted => "ERR_MEMORY_SOURCE_UNTRUSTED",
    UserSessionRequired => "ERR_USER_SESSION_REQUIRED",
    ProposalNotPending => "ERR_PROPOSAL_NOT_PENDING",
    ProposalVersionConflict => "ERR_PROPOSAL_VERSION_CONFLICT",
    ProposalDigestMismatch => "ERR_PROPOSAL_DIGEST_MISMATCH",
    AuditWriteFailed => "ERR_AUDIT_WRITE_FAILED",

    InvalidTheme => "ERR_THEME_INVALID",
    InvalidLayout => "ERR_LAYOUT_INVALID",
    PluginInvalid => "ERR_PLUGIN_INVALID",
    PluginPermissionDenied => "ERR_PLUGIN_PERMISSION_DENIED",
    PluginExternalDisabled => "ERR_PLUGIN_EXTERNAL_DISABLED",
    PluginBuiltinImmutable => "ERR_PLUGIN_BUILTIN_IMMUTABLE",

    CodexUnavailable => "ERR_CODEX_UNAVAILABLE",
    CodexAuth => "ERR_CODEX_AUTH",
    CodexProtocol => "ERR_CODEX_PROTOCOL",
    CodexFailed => "ERR_CODEX_FAILED",
    CredentialCleanup => "ERR_CREDENTIAL_CLEANUP_FAILED",

    ClaudeUnavailable => "ERR_CLAUDE_UNAVAILABLE",
    ClaudeAuth => "ERR_CLAUDE_AUTH",
    ClaudeProtocol => "ERR_CLAUDE_PROTOCOL",
    ClaudeFailed => "ERR_CLAUDE_FAILED",
    AntigravityUnavailable => "ERR_ANTIGRAVITY_UNAVAILABLE",
    AntigravityAuth => "ERR_ANTIGRAVITY_AUTH",
    AntigravityProtocol => "ERR_ANTIGRAVITY_PROTOCOL",
    AntigravityFailed => "ERR_ANTIGRAVITY_FAILED",
    AcpUnavailable => "ERR_ACP_UNAVAILABLE",
    AcpAuth => "ERR_ACP_AUTH",
    AcpProtocol => "ERR_ACP_PROTOCOL",
    AcpFailed => "ERR_ACP_FAILED",
    CapabilityUnsupported => "ERR_CAPABILITY_UNSUPPORTED",
    TurnNotActive => "ERR_TURN_NOT_ACTIVE",
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("{code}: {message}")]
pub struct M1Error {
    code: ErrorCode,
    message: String,
}

impl M1Error {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }

    /// The engine did not declare `capability`. Callers have to degrade visibly; nothing was
    /// tried in its place.
    pub fn capability_unsupported(capability: &str) -> Self {
        Self::new(ErrorCode::CapabilityUnsupported, format!("the agent does not support {capability:?}"))
    }

    pub fn code(&self) -> ErrorCode {
        self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl From<rusqlite::Error> for M1Error {
    fn from(e: rusqlite::Error) -> Self {
        Self::new(ErrorCode::Storage, e.to_string())
    }
}

impl From<serde_json::Error> for M1Error {
    fn from(e: serde_json::Error) -> Self {
        Self::new(ErrorCode::Json, e.to_string())
    }
}

impl From<std::io::Error> for M1Error {
    fn from(e: std::io::Error) -> Self {
        Self::new(ErrorCode::Io, e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, M1Error>;

/// Shorthand for `Err(M1Error::new(code, message))`.
pub(crate) fn fail<T>(code: ErrorCode, message: impl Into<String>) -> Result<T> {
    Err(M1Error::new(code, message))
}
