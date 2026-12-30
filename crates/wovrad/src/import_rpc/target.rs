//! Which project a session goes to. A preview shows, and an import does, what is decided here.
//!
//! A directory belongs to the project of its repository, wherever in that repository or in which
//! of its worktrees it is. A new project gets the standard level, so none is ever made of
//! something that is part of a stricter one: either that one is meant, or the user has to say.

use super::{Imported, find_imported, invalid};
use crate::v2_store::{GitWorkspaceSnapshot, ProjectRecord, V2Store, dir_name, inspect_git_snapshot};
use serde_json::{Value, json};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashMap},
    io::ErrorKind,
    path::{Path, PathBuf},
    process::Command,
    rc::Rc,
};
use wovra_import::{HostEnv, ImportedSession, redact::scrub_path};
use wovra_m1::{
    ErrorCode, M1Error,
    util::{canonical_path, names_below, normalize_windows_drive_path, sha256_hex},
};
use wovra_proxy::{SubscriptionMode, WorkspaceSensitivity};

/// Where the user wants sessions to go, if they said so.
#[derive(Debug, Default)]
pub struct Wish {
    pub dir: Option<PathBuf>,
    pub project_id: Option<String>,
    /// A session that is here already stays in its project, although another one is named.
    pub keep_project: bool,
}

#[derive(Debug, Clone)]
pub enum Owner {
    Existing(Box<ProjectRecord>),
    New(PathBuf),
}

#[derive(Debug, Clone)]
pub struct Target {
    pub owner: Owner,
    /// The worktree of that project the session worked in, if it was one.
    pub worktree: Option<PathBuf>,
    /// The session itself, if it was imported before.
    pub session_id: Option<String>,
    /// How far that one went when this was decided. 0 for a new one.
    pub revision: u64,
    /// Said to the user: it is not where the source says.
    pub note: Option<String>,
    /// The projects there were when this was decided.
    pub projects: Rc<Projects>,
}

/// What decides about where a session goes and what that means for it.
#[derive(Debug, Clone, PartialEq)]
pub struct Known {
    repo_path: String,
    sensitivity: WorkspaceSensitivity,
    subscription_mode: SubscriptionMode,
    policy_version: u64,
}

pub type Projects = BTreeMap<String, Known>;

pub fn known(projects: &[ProjectRecord]) -> Projects {
    let known = |p: &ProjectRecord| Known {
        repo_path: p.repo_path.clone(),
        sensitivity: p.sensitivity,
        subscription_mode: p.subscription_mode,
        policy_version: p.policy_version,
    };
    projects.iter().map(|p| (p.project_id.clone(), known(p))).collect()
}

pub fn new_project_id(dir: &Path) -> String {
    format!("proj-{}", &sha256_hex(dir.display().to_string().as_bytes())[..12])
}

impl Target {
    pub fn project_id(&self) -> String {
        match &self.owner {
            Owner::Existing(p) => p.project_id.clone(),
            Owner::New(dir) => new_project_id(dir),
        }
    }

    /// Names everything the user is shown and agrees to: this version of the source, where it goes
    /// and under which rules, and what is there already. Making a project is no difference, so
    /// that sessions of one import can go to a project the first of them has made.
    pub fn binding(&self, source_version: &str) -> String {
        let (path, level) = match &self.owner {
            Owner::Existing(p) => {
                (p.repo_path.clone(), (p.sensitivity, p.subscription_mode, p.policy_version))
            }
            Owner::New(dir) => (
                dir.display().to_string(),
                (WorkspaceSensitivity::Standard, SubscriptionMode::SmoothAttended, 1),
            ),
        };
        let worktree = self.worktree.as_ref().map(|w| w.display().to_string());
        let all =
            json!([source_version, self.project_id(), path, level, worktree, self.session_id, self.revision]);
        sha256_hex(all.to_string().as_bytes())
    }

    pub fn shown(&self) -> Value {
        let mut v = match &self.owner {
            Owner::Existing(p) => json!({
                "action": "existing",
                "project_name": p.name,
                "project_path": p.repo_path,
                "sensitivity": p.sensitivity,
                "subscription_mode": p.subscription_mode,
                "policy_version": p.policy_version,
            }),
            Owner::New(dir) => json!({
                "action": "new",
                "project_name": dir_name(dir, "Project"),
                "project_path": dir.display().to_string(),
                "sensitivity": WorkspaceSensitivity::Standard,
                "subscription_mode": SubscriptionMode::SmoothAttended,
                "policy_version": 1,
            }),
        };
        v["project_id"] = json!(self.project_id());
        v["worktree_path"] = json!(self.worktree.as_ref().map(|w| w.display().to_string()));
        v["note"] = json!(self.note);
        v
    }
}

/// Why a session goes nowhere until the user has said more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// `needs_project`, `project_conflict` or `unsafe_path`.
    pub code: &'static str,
    pub reason: String,
    /// The stricter project it would conflict with.
    project_id: Option<String>,
}

fn refuse<T>(code: &'static str, reason: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal { code, reason: reason.into(), project_id: None })
}

fn conflict<T>(shown: &str, p: &ProjectRecord) -> Result<T, Refusal> {
    Err(Refusal {
        code: CONFLICT,
        reason: format!(
            "{shown} shares files with project {:?} ({}), which has a stricter security level; \
             say with project_id which project it belongs to",
            p.name, p.project_id
        ),
        project_id: Some(p.project_id.clone()),
    })
}

const CONFLICT: &str = "project_conflict";

/// The directory of a project as directories are spelled now, whatever it is stored as.
fn place(p: &ProjectRecord) -> PathBuf {
    normalize_windows_drive_path(Path::new(&p.repo_path))
}

/// Where `path` is or would be, although its end does not exist.
fn resolved(path: &Path) -> PathBuf {
    let there = path.ancestors().find_map(|a| Some((a, canonical_path(a).ok()?)));
    let whole = |(a, mut real): (&Path, PathBuf)| {
        real.extend(path.strip_prefix(a).ok()?);
        Some(real)
    };
    there.and_then(whole).unwrap_or_else(|| path.to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Repository {
    /// Of this worktree.
    top: PathBuf,
    /// What all its worktrees share.
    common: PathBuf,
}

impl Repository {
    /// The worktree it began with.
    fn main(&self) -> PathBuf {
        let main = self.common.parent().filter(|p| self.common.ends_with(".git") && p.is_dir());
        // On its own it may be short enough for another spelling.
        main.and_then(|p| canonical_path(p).ok()).unwrap_or_else(|| self.top.clone())
    }
}

/// The nearest strict project `dir` is in.
fn strict_around<'p>(projects: &'p [ProjectRecord], dir: &Path) -> Option<&'p ProjectRecord> {
    let below = |p: &ProjectRecord| names_below(dir, &place(p)).map(|names| names.len());
    let around = projects.iter().filter(|p| p.is_strict()).filter_map(|p| Some((below(p)?, p)));
    around.min_by_key(|(n, _)| *n).map(|(_, p)| p)
}

/// What repository a directory is part of.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Probe {
    In(Repository),
    /// Of none, or only of one that says nothing about it.
    Outside,
    /// Of some, but Git does not say of which: it may refuse to, or not start in a directory with
    /// a long name. What the worktrees share is known if this is the one it began with.
    Unclear(Option<PathBuf>),
}

impl Probe {
    /// Asks Git, once.
    fn new(dir: &Path, home: Option<&Path>) -> Self {
        // Some keep all of their home directory in one. That says nothing about what is in it.
        // What may not be looked at may be there, but not what cannot have such a name.
        let may_exist = |git: &Path| match git.try_exists() {
            Ok(there) => there,
            Err(e) => e.kind() != ErrorKind::InvalidFilename,
        };
        let is_ignored = |top: &Path| home == Some(top) && dir != top;
        let out = Command::new("git")
            .args(["rev-parse", "--path-format=absolute", "--show-toplevel", "--git-common-dir"])
            .current_dir(dir)
            .output();
        let found = out.ok().filter(|o| o.status.success()).map(|o| {
            let out = String::from_utf8(o.stdout).ok()?;
            let mut lines = out.lines().map(|l| canonical_path(l).ok());
            Some(Repository { top: lines.next()??, common: lines.next()?? })
        });
        match found {
            Some(Some(r)) if is_ignored(&r.top) => Self::Outside,
            Some(Some(r)) => Self::In(r),
            Some(None) => Self::Unclear(None),
            None => match dir.ancestors().find(|a| may_exist(&a.join(".git"))) {
                Some(top) if !is_ignored(top) => {
                    let git = top.join(".git");
                    Self::Unclear(canonical_path(&git).ok().filter(|_| git.is_dir()))
                }
                _ => Self::Outside,
            },
        }
    }

    fn found(self) -> Option<Repository> {
        if let Self::In(r) = self { Some(r) } else { None }
    }
}

pub struct Targets<'a> {
    store: &'a V2Store,
    home: Option<PathBuf>,
    projects: Vec<ProjectRecord>,
    known: Rc<Projects>,
    /// Git is asked once for each directory, and never while the database is locked.
    repositories: HashMap<PathBuf, Probe>,
    snapshots: HashMap<PathBuf, GitWorkspaceSnapshot>,
}

impl<'a> Targets<'a> {
    pub fn new(store: &'a V2Store, env: &HostEnv) -> Result<Self, M1Error> {
        let mut new = Self {
            store,
            home: env.home.as_ref().and_then(|h| canonical_path(h).ok()),
            projects: vec![],
            known: Rc::default(),
            repositories: HashMap::new(),
            snapshots: HashMap::new(),
        };
        new.reload()?;
        Ok(new)
    }

    /// Looks at the projects again, after some were made.
    pub fn reload(&mut self) -> Result<(), M1Error> {
        self.projects = self.store.list_projects(true)?;
        self.known = Rc::new(known(&self.projects));
        Ok(())
    }

    pub fn snapshot(&mut self, dir: &Path) -> GitWorkspaceSnapshot {
        let make = || {
            let mut git = inspect_git_snapshot(dir);
            git.branch = git.branch.filter(|b| scrub_path(b).1 == 0);
            git
        };
        self.snapshots.entry(dir.to_owned()).or_insert_with(make).clone()
    }

    fn repository(&mut self, dir: &Path) -> Probe {
        let find = || Probe::new(dir, self.home.as_deref());
        self.repositories.entry(dir.to_owned()).or_insert_with(find).clone()
    }

    /// Checks what the user wished for, before anything is read.
    pub fn check(&self, wish: &Wish) -> Result<(), M1Error> {
        if wish.dir.is_some() && wish.project_id.is_some() {
            return Err(invalid("project_dir and project_id cannot both be given"));
        }
        if let Some(d) = &wish.dir {
            if !d.is_dir() {
                return Err(invalid(format!("{} is not a directory", d.display())));
            }
            if scrub_path(&d.display().to_string()).1 > 0 {
                return Err(invalid("the name of this directory looks like it has a credential in it"));
            }
        }
        match &wish.project_id {
            Some(id) if !self.projects.iter().any(|p| p.project_id == *id) => {
                Err(M1Error::new(ErrorCode::NotFound, format!("project {id:?} not found")))
            }
            _ => Ok(()),
        }
    }

    pub fn of(&mut self, s: &ImportedSession, wish: &Wish) -> Result<Result<Target, Refusal>, M1Error> {
        let here = find_imported(&self.store.db(), &s.idempotency_key)?;
        let wished = self.wished(s, wish);
        let Some(Imported { session_id, project_id, worktree, revision }) = here else { return Ok(wished) };
        let Some(project) = self.projects.iter().find(|p| p.project_id == project_id).cloned() else {
            // Made since the projects were looked at.
            return Err(M1Error::new(ErrorCode::VersionConflict, "the projects were changed; try again"));
        };
        // It stays where it is, whatever the source says about its directory now. That must not
        // go against what the user said, nor put into an open project what is now of a strict one.
        let named = wish.dir.is_some() || wish.project_id.is_some();
        if !wish.keep_project {
            match &wished {
                Err(e) if named => return Ok(Err(e.clone())),
                // It may be in that very project, because the user has said so before.
                Err(e) if e.code == CONFLICT && e.project_id.as_ref() != Some(&project_id) => {
                    let mut e = e.clone();
                    e.reason = format!(
                        "{}, or confirm with keep_project that it stays in project {:?} ({project_id})",
                        e.reason, project.name
                    );
                    return Ok(Err(e));
                }
                Ok(t) if t.project_id() != project_id => {
                    let strict = matches!(&t.owner, Owner::Existing(p) if p.is_strict());
                    if named || strict && !project.is_strict() {
                        return Ok(refuse(
                            CONFLICT,
                            format!(
                                "it was imported to project {:?} ({project_id}) before, and this would be another one; \
                                 confirm with keep_project that it stays there",
                                project.name
                            ),
                        ));
                    }
                }
                _ => {}
            }
        }
        Ok(Ok(Target {
            owner: Owner::Existing(Box::new(project)),
            worktree: worktree.map(PathBuf::from),
            session_id: Some(session_id),
            revision,
            note: None,
            projects: Rc::clone(&self.known),
        }))
    }

    /// Where a session goes that is not here yet.
    fn wished(&mut self, s: &ImportedSession, wish: &Wish) -> Result<Target, Refusal> {
        if let Some(dir) = &wish.dir {
            return self.owner(dir, None);
        }
        let named = self.named(s);
        let Some(id) = &wish.project_id else { return named.and_then(|(dir, note)| self.owner(&dir, note)) };
        let Some(project) = self.projects.iter().find(|p| p.project_id == *id).cloned() else {
            return refuse("needs_project", "this project does not exist any more");
        };
        // One of its worktrees is still known as such.
        let worked_in = named.ok().and_then(|(dir, _)| self.repository(&dir).found());
        let own = self.repository(Path::new(&project.repo_path)).found();
        let worktree = match (worked_in, own) {
            (Some(w), Some(o)) if w.common == o.common && w.top != o.top => Some(w.top),
            _ => None,
        };
        Ok(self.existing(project, worktree, None))
    }

    fn existing(&self, p: ProjectRecord, worktree: Option<PathBuf>, note: Option<String>) -> Target {
        let projects = Rc::clone(&self.known);
        Target {
            owner: Owner::Existing(Box::new(p)),
            worktree,
            session_id: None,
            revision: 0,
            note,
            projects,
        }
    }

    /// The directory the source names, or the repository around it if that is all that is left.
    fn named(&self, s: &ImportedSession) -> Result<(PathBuf, Option<String>), Refusal> {
        const CHOOSE: &str = "choose a project directory for it";
        let (Some(path), Some(shown)) = (s.local_path.as_ref().map(|p| p.as_path()), &s.project_path) else {
            return refuse("needs_project", format!("the source does not say where it worked; {CHOOSE}"));
        };
        if scrub_path(&path.display().to_string()).1 > 0 {
            let why = format!("the name of its directory looks like it has a credential in it; {CHOOSE}");
            return refuse("unsafe_path", why);
        }
        if !path.is_absolute() {
            return refuse("needs_project", format!("{shown:?} is no directory on this computer; {CHOOSE}"));
        }
        if path.is_dir()
            && let Ok(dir) = canonical_path(path)
        {
            return self.safe(dir).map(|dir| (dir, None));
        }
        // A worktree that is gone, or a directory below: the repository around it may still exist.
        let repository = path.ancestors().skip(1).find(|a| a.join(".git").exists());
        let repository =
            repository.and_then(|r| canonical_path(r).ok()).filter(|r| self.home.as_ref() != Some(r));
        // It was in a strict project that is nearer than that.
        let gone = resolved(path);
        if let Some(p) = strict_around(&self.projects, &gone)
            && repository.as_ref().is_none_or(|r| names_below(r, &place(p)).is_none())
        {
            return conflict(shown, p);
        }
        match repository {
            Some(r) => {
                let r = self.safe(r)?;
                let note = format!("{shown} does not exist any more; imported to {}", r.display());
                Ok((r, Some(note)))
            }
            None => refuse("needs_project", format!("{shown} does not exist on this computer; {CHOOSE}")),
        }
    }

    /// Links may have led to a name that must not be stored.
    fn safe(&self, dir: PathBuf) -> Result<PathBuf, Refusal> {
        if scrub_path(&dir.display().to_string()).1 > 0 {
            return refuse("unsafe_path", "the name of its directory looks like it has a credential in it");
        }
        Ok(dir)
    }

    /// The project `dir` belongs to, or the one to be made for it.
    fn owner(&mut self, dir: &Path, note: Option<String>) -> Result<Target, Refusal> {
        let probe = self.repository(dir);
        let projects = self.projects.clone();
        // Whether it may be of the same repository as a strict project, for all that Git says.
        let mut is_unclear = matches!(probe, Probe::Unclear(_)) && projects.iter().any(|p| p.is_strict());
        let repository = probe.found();
        // Those of the same repository, and those around the directory, the nearest first.
        let mut same = vec![];
        let mut around = vec![];
        for p in &projects {
            let place = &*place(p);
            let below = names_below(dir, place).map(|names| names.len());
            // Git is not asked about each project for a directory outside of any repository.
            let of = if repository.is_some() { self.repository(place) } else { Probe::Outside };
            if let (Probe::Unclear(common), Some(r)) = (&of, &repository) {
                is_unclear |= p.is_strict() && common.as_ref().is_none_or(|c| *c == r.common);
            }
            let of = of.found();
            if let (Some(a), Some(b)) = (&repository, &of)
                && a.common == b.common
            {
                // The same part of the repository in another worktree is the same part of it.
                let part = names_below(place, &b.top).unwrap_or_default();
                let covers = names_below(dir, &a.top).is_some_and(|d| d.starts_with(&part));
                let order = (Reverse(part.len()), below.is_none(), place != a.main());
                same.push((p, covers, b.top.clone(), order));
            } else if let Some(below) = below {
                around.push((below, p));
            }
        }
        same.sort_by_key(|(.., order)| *order);
        around.sort_by_key(|(below, _)| *below);
        let around: Vec<_> = around.into_iter().map(|(_, p)| p).collect();

        let shown = scrub_path(&dir.display().to_string()).0;
        let unclear = || {
            let why = format!(
                "Git does not say whether {shown} is in the same repository as a project with a stricter \
                 security level; say with project_id which project it belongs to"
            );
            refuse(CONFLICT, why)
        };
        // The one that is just this directory, or else that of its part of the repository.
        let mut here = projects.iter().filter(|p| names_below(dir, &place(p)).is_some_and(|n| n.is_empty()));
        let own = here.next().map(|p| (p, None));
        if here.next().is_some() {
            let why =
                format!("{shown} is the directory of several projects; say with project_id which is meant");
            return refuse(CONFLICT, why);
        }
        let own = own.or_else(|| {
            let (p, _, top, _) = same.iter().find(|(_, covers, ..)| *covers)?;
            let r = repository.as_ref()?;
            Some((*p, (*top != r.top).then(|| r.top.clone())))
        });
        if let Some((p, worktree)) = own {
            // An open project inside of a strict one says nothing about which of both is meant.
            let within = same.iter().filter(|(_, covers, ..)| *covers).map(|(p, ..)| *p);
            let strict = within.chain(around.iter().copied()).find(|p| p.is_strict());
            return match strict.filter(|_| !p.is_strict()) {
                Some(strict) => conflict(&shown, strict),
                None if is_unclear && !p.is_strict() => unclear(),
                None => Ok(self.existing(p.clone(), worktree, note)),
            };
        }
        let strict = same.iter().map(|(p, ..)| *p).chain(around.iter().copied()).find(|p| p.is_strict());
        if let Some(p) = strict {
            if repository.is_none() && names_below(dir, &place(p)).is_some() {
                return Ok(self.existing(p.clone(), None, note));
            }
            return conflict(&shown, p);
        }
        if is_unclear {
            return unclear();
        }
        let (dir, worktree) = match &repository {
            Some(r) => (r.main(), (r.main() != r.top).then(|| r.top.clone())),
            None => (dir.to_owned(), None),
        };
        let dir = self.safe(dir)?;
        let worktree = worktree.map(|w| self.safe(w)).transpose()?;
        let projects = Rc::clone(&self.known);
        Ok(Target { owner: Owner::New(dir), worktree, session_id: None, revision: 0, note, projects })
    }
}
