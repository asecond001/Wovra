use std::{fmt, str::FromStr};

/// An independently ordered event stream with one visibility scope.
///
/// Memory private to a Buddy has no feed, and no name that could be mistaken for one parses.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Feed {
    Directory,
    Approvals,
    Session(String),
    /// Graphs of one session.
    Graph(String),
    /// Approvals and external effects of one session.
    ApprovalsSession(String),
    MemoryUser,
    MemoryProject(String),
    MemoryTask(String),
}

impl Feed {
    pub fn session(id: impl Into<String>) -> Self {
        Feed::Session(id.into())
    }
    /// The session whose blocks this feed carries.
    pub fn session_id(&self) -> Option<&str> {
        match self {
            Feed::Session(s) => Some(s),
            _ => None,
        }
    }
    /// The session a reader must have access to, for every kind of feed that belongs to one.
    pub fn scope_session(&self) -> Option<&str> {
        match self {
            Feed::Session(s) | Feed::Graph(s) | Feed::ApprovalsSession(s) => Some(s),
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
            Feed::Graph(s) => write!(f, "graph:{s}"),
            Feed::ApprovalsSession(s) => write!(f, "approvals:{s}"),
            Feed::MemoryUser => f.write_str("memory:user"),
            Feed::MemoryProject(p) => write!(f, "memory:project:{p}"),
            Feed::MemoryTask(t) => write!(f, "memory:task:{t}"),
        }
    }
}

/// Whether a name refers to memory that must stay on its device, however it is spelled.
fn names_private_memory(s: &str) -> bool {
    s.split(':').any(|part| {
        part.chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .eq("buddyprivate".chars())
    })
}

impl FromStr for Feed {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        let id = |v: &str| if v.is_empty() { Err(()) } else { Ok(v.to_owned()) };
        if let Some(scope) = s.strip_prefix("memory:") {
            if names_private_memory(s) {
                return Err(());
            }
            return match scope.split_once(':') {
                None if scope == "user" => Ok(Feed::MemoryUser),
                Some(("project", p)) => id(p).map(Feed::MemoryProject),
                Some(("task", t)) => id(t).map(Feed::MemoryTask),
                _ => Err(()),
            };
        }
        match s {
            "directory" => Ok(Feed::Directory),
            "approvals" => Ok(Feed::Approvals),
            _ => match s.split_once(':') {
                Some(("session", v)) => id(v).map(Feed::Session),
                Some(("graph", v)) => id(v).map(Feed::Graph),
                Some(("approvals", v)) => id(v).map(Feed::ApprovalsSession),
                _ => Err(()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_feed_name_round_trips() {
        for (name, feed) in [
            ("directory", Feed::Directory),
            ("approvals", Feed::Approvals),
            ("session:a:b", Feed::Session("a:b".into())),
            ("graph:s1", Feed::Graph("s1".into())),
            ("approvals:s1", Feed::ApprovalsSession("s1".into())),
            ("memory:user", Feed::MemoryUser),
            ("memory:project:p1", Feed::MemoryProject("p1".into())),
            ("memory:task:t1", Feed::MemoryTask("t1".into())),
        ] {
            assert_eq!(name.parse(), Ok(feed.clone()), "{name}");
            assert_eq!(feed.to_string(), name);
        }
        assert_eq!(Feed::Graph("s1".into()).session_id(), None, "holds no blocks");
        assert_eq!(Feed::Graph("s1".into()).scope_session(), Some("s1"));
        assert_eq!(Feed::ApprovalsSession("s1".into()).scope_session(), Some("s1"));
    }

    #[test]
    fn private_memory_and_incomplete_names_are_not_feeds() {
        for name in [
            "memory:private",
            "memory:private:b1",
            "memory:Private",
            "memory:buddy_private",
            "memory:buddy_private:b1",
            "memory:buddy-private",
            "memory:BuddyPrivate:b1",
            "memory:task:buddy_private",
            "memory:project:buddy_private:b1",
            "buddy_private",
            "buddy_private:b1",
            "private:b1",
            "memory",
            "memory:",
            "memory:user:u1",
            "memory:project",
            "memory:project:",
            "memory:task:",
            "graph:",
            "graph",
            "approvals:",
            "session:",
            "",
        ] {
            assert_eq!(name.parse::<Feed>(), Err(()), "{name:?}");
        }
    }
}
