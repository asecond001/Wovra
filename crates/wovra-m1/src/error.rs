use thiserror::Error;

#[derive(Debug, Error)]
pub enum M1Error {
    #[error("unauthorized memory access: {0}")]
    UnauthorizedMemory(String),
    #[error("sandbox violation: {0}")]
    SandboxViolation(String),
    #[error("invalid task graph: {0}")]
    InvalidGraph(String),
    #[error("budget exceeded: requested {requested}, available {available}")]
    BudgetExceeded { requested: u64, available: u64 },
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid config: {0}")]
    InvalidConfig(String),
    #[error("invalid plugin: {0}")]
    InvalidPlugin(String),
    #[error("git error: {0}")]
    Git(String),
    #[error("agent adapter error: {0}")]
    Adapter(String),
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, M1Error>;
