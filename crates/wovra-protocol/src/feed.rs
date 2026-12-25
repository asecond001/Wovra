use std::{fmt, str::FromStr};

/// An independently ordered event stream with one visibility scope.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Feed {
    Directory,
    Approvals,
    Session(String),
}

impl Feed {
    pub fn session(id: impl Into<String>) -> Self {
        Feed::Session(id.into())
    }
    pub fn session_id(&self) -> Option<&str> {
        match self {
            Feed::Session(s) => Some(s),
            _ => None,
        }
    }
}

impl fmt::Display for Feed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Feed::Directory => f.write_str("directory"),
            Feed::Approvals => f.write_str("approvals"),
            Feed::Session(s) => write!(f, "session:{s}"),
        }
    }
}

impl FromStr for Feed {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        match s {
            "directory" => Ok(Feed::Directory),
            "approvals" => Ok(Feed::Approvals),
            _ => match s.strip_prefix("session:") {
                Some(id) if !id.is_empty() => Ok(Feed::Session(id.to_owned())),
                _ => Err(()),
            },
        }
    }
}
