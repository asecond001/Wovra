//! Workspace terminal: a fixed set of read-only tools, never a shell.
//!
//! The command line is split into words here and nothing is expanded. File tools go through
//! [`WorkspaceGuard`]; three read-only Git commands run in a read-only sandbox after the same
//! guard has checked every file they may open, so `cat` and `git diff` refuse the same files.
//!
//! Arguments, bytes read and bytes printed are limited while the work is being done. Nothing
//! is collected first and cut afterwards.

use crate::{
    dirfd::FileKind,
    error::{ErrorCode, M1Error, Result, fail},
    git_iso::{self, RepoIdentity},
    isolation::CommandOutput,
    sandbox::WorkspaceGuard,
    supervisor::{Limits, Termination},
    util::clip,
};
use std::{collections::VecDeque, io::Read, time::Duration};

const MAX_LINE: usize = 16 * 1024;
const MAX_ARGS: usize = 64;
/// Bytes one command may read from files, over all its arguments.
const MAX_READ: usize = 16 * 1024 * 1024;
const MAX_OUTPUT: usize = 1024 * 1024;
/// Entries one `find` may look at.
const MAX_VISITED: usize = 50_000;
const TRUNCATED: &str = "\n[output truncated]\n";

/// Output with a fixed budget. [`Sink::push`] answers whether more is welcome.
#[derive(Default)]
struct Sink {
    out: Vec<u8>,
    full: bool,
}

impl Sink {
    fn push(&mut self, bytes: &[u8]) -> bool {
        let room = MAX_OUTPUT - self.out.len();
        self.out.extend_from_slice(&bytes[..bytes.len().min(room)]);
        self.full |= bytes.len() > room;
        !self.full
    }

    fn finish(self) -> String {
        let mut text = String::from_utf8_lossy(&self.out).into_owned();
        if self.full {
            text.push_str(TRUNCATED);
        }
        text
    }
}

/// Reads files in small pieces and counts them against one budget per command.
struct Files<'a> {
    guard: &'a WorkspaceGuard,
    left: usize,
}

impl Files<'_> {
    /// Hands the file to `each` piece by piece until it answers `false`.
    fn read(&mut self, path: &str, mut each: impl FnMut(&[u8]) -> bool) -> Result<()> {
        let mut file = self.guard.open_read(path)?;
        let mut buf = [0u8; 16 * 1024];
        loop {
            match file.read(&mut buf)? {
                0 => return Ok(()),
                n if n > self.left => {
                    return fail(
                        ErrorCode::ProcessOutputLimit,
                        format!("a command may read at most {MAX_READ} bytes"),
                    );
                }
                n => {
                    self.left -= n;
                    if !each(&buf[..n]) {
                        return Ok(());
                    }
                }
            }
        }
    }
}

/// Keeps `git diff` and `git log` from printing files the guard would refuse.
const GIT_HIDDEN: &[&str] = &[
    ":(exclude,icase,glob)**/.env",
    ":(exclude,icase,glob)**/.env.*",
    ":(exclude,icase,glob)**/*.pem",
    ":(exclude,icase,glob)**/*.key",
    ":(exclude,icase,glob)**/*.p12",
    ":(exclude,icase,glob)**/*.p8",
    ":(exclude,icase,glob)**/*.pfx",
    ":(exclude,icase,glob)**/*.keystore",
    ":(exclude,icase,glob)**/*.jks",
    ":(exclude,icase,glob)**/*.mobileprovision",
    ":(exclude,icase,glob)**/.netrc",
    ":(exclude,icase,glob)**/.pypirc",
    ":(exclude,icase,glob)**/.git-credentials",
    ":(exclude,icase,glob)**/id_rsa",
    ":(exclude,icase,glob)**/id_dsa",
    ":(exclude,icase,glob)**/id_ecdsa",
    ":(exclude,icase,glob)**/id_ed25519",
    ":(exclude,icase,glob)**/.ssh/**",
    ":(exclude,icase,glob)**/.aws/**",
    ":(exclude,icase,glob)**/.gnupg/**",
    ":(exclude,icase,glob)**/.kube/**",
    ":(exclude,icase,glob)**/.docker/**",
    ":(exclude,icase,glob)**/.codex/**",
    ":(exclude,icase,glob)**/.tokenvane-signing/**",
];

/// One command line, split into words once. What is logged about it and what runs come from the
/// same words.
#[derive(Debug)]
pub struct CommandLine(Vec<String>);

impl CommandLine {
    pub fn parse(line: &str) -> Result<Self> {
        if line.len() > MAX_LINE {
            return fail(
                ErrorCode::InvalidArgument,
                format!("a command line may hold at most {MAX_LINE} bytes"),
            );
        }
        let words = split(line)?;
        if words.len() > MAX_ARGS {
            return fail(ErrorCode::InvalidArgument, format!("a command may have at most {MAX_ARGS} words"));
        }
        Ok(Self(words))
    }

    /// The program if it is a plain name. Used for audit rows, which never store the full command.
    pub fn label(&self) -> &str {
        let word = self.0.first().map_or("", String::as_str);
        let plain =
            word.len() <= 24 && word.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
        if plain { word } else { "(other)" }
    }
}

/// Supplies the repository the workspace is bound to, or the reason why there is none to use.
pub type BoundRepo<'a> = &'a dyn Fn() -> Result<RepoIdentity>;

/// Splits a line into words. Quotes group text; any active shell syntax is refused.
fn split(line: &str) -> Result<Vec<String>> {
    let shell = |c: char| {
        fail(
            ErrorCode::ShellDisabled,
            format!("shell syntax {c:?} is not available; only the listed read-only tools run here"),
        )
    };
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\'' | '"' => {
                let w = word.get_or_insert_default();
                loop {
                    match chars.next() {
                        Some(q) if q == c => break,
                        Some(x @ ('$' | '`' | '\\')) if c == '"' => return shell(x),
                        Some('\0') | None => return fail(ErrorCode::InvalidArgument, "unterminated quote"),
                        Some(x) => w.push(x),
                    }
                }
            }
            '|' | '&' | ';' | '<' | '>' | '`' | '$' | '(' | ')' | '{' | '}' | '*' | '?' | '\\' | '\n'
            | '\r' | '\0' | '#' | '!' => return shell(c),
            c if c.is_whitespace() => words.extend(word.take()),
            c => word.get_or_insert_default().push(c),
        }
    }
    words.extend(word);
    Ok(words)
}

/// Runs one command line in the workspace pinned by `guard`. Whatever is dispatched to Git asks
/// `repo` for the bound repository and refuses any other; there is no way to run it without.
pub fn exec(guard: &WorkspaceGuard, repo: BoundRepo<'_>, command: &CommandLine) -> Result<CommandOutput> {
    guard.verify_root()?;
    let Some((program, args)) = command.0.split_first() else {
        return Ok(CommandOutput { exit_code: 0, stdout: String::new(), stderr: String::new() });
    };
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut out = Sink::default();
    let mut files = Files { guard, left: MAX_READ };
    match program.as_str() {
        "pwd" => _ = out.push(format!("{}\n", guard.root().display()).as_bytes()),
        "echo" => _ = out.push(format!("{}\n", args.join(" ")).as_bytes()),
        "ls" => ls(guard, &args, &mut out)?,
        "cat" => {
            let (_, paths) = options(&args, &[], &[])?;
            need(&paths)?;
            for p in paths {
                files.read(p, |piece| out.push(piece))?;
                if out.full {
                    break;
                }
            }
        }
        "head" | "tail" => head_tail(&mut files, &args, program == "head", &mut out)?,
        "wc" => wc(&mut files, &args, &mut out)?,
        "stat" => {
            let (_, paths) = options(&args, &[], &[])?;
            need(&paths)?;
            for p in paths {
                let (path, meta) = guard.stat(p)?;
                let kind = if meta.is_dir() { "directory" } else { "file" };
                out.push(format!("{}\t{kind}\t{} bytes\n", path.display(), meta.len).as_bytes());
            }
        }
        "find" => find(guard, &args, &mut out)?,
        "git" => return git(guard, repo, &args),
        other => {
            return fail(
                ErrorCode::CommandDenied,
                format!(
                    "{:?} is not available; use pwd, ls, cat, head, tail, wc, stat, echo, find, git status, git diff or git log",
                    clip(other, 60)
                ),
            );
        }
    }
    Ok(CommandOutput { exit_code: 0, stdout: out.finish(), stderr: String::new() })
}

/// Flags with their values; the value is empty for plain switches.
type Options<'a> = Vec<(&'a str, &'a str)>;

/// Separates allowed flags (and flags taking a value) from path operands.
fn options<'a>(args: &[&'a str], flags: &[&str], valued: &[&str]) -> Result<(Options<'a>, Vec<&'a str>)> {
    let (mut found, mut paths) = (Vec::new(), Vec::new());
    let mut it = args.iter();
    while let Some(&a) = it.next() {
        if valued.contains(&a) {
            match it.next() {
                Some(v) => found.push((a, *v)),
                None => return fail(ErrorCode::InvalidArgument, format!("{a} needs a value")),
            }
        } else if flags.contains(&a) {
            found.push((a, ""));
        } else if a == "--" {
            paths.extend(it.by_ref());
        } else if a.starts_with('-') {
            return fail(ErrorCode::CommandDenied, format!("option {:?} is not available", clip(a, 40)));
        } else {
            paths.push(a);
        }
    }
    Ok((found, paths))
}

fn need(paths: &[&str]) -> Result<()> {
    if paths.is_empty() {
        fail(ErrorCode::InvalidArgument, "a file inside the workspace is required")
    } else {
        Ok(())
    }
}

fn number(value: &str) -> Result<usize> {
    value.parse().ok().filter(|n| *n <= 100_000).ok_or_else(|| {
        M1Error::new(ErrorCode::InvalidArgument, format!("{:?} is not a valid count", clip(value, 20)))
    })
}

fn ls(guard: &WorkspaceGuard, args: &[&str], out: &mut Sink) -> Result<()> {
    let (flags, paths) = options(args, &["-l", "-a", "-la", "-al", "-1"], &[])?;
    let long = flags.iter().any(|(f, _)| f.contains('l'));
    let all = flags.iter().any(|(f, _)| f.contains('a'));
    let paths = if paths.is_empty() { vec!["."] } else { paths };
    for p in &paths {
        let (path, meta) = guard.stat(p)?;
        if !meta.is_dir() {
            out.push(format!("{}\n", path.display()).as_bytes());
            continue;
        }
        if paths.len() > 1 {
            out.push(format!("{}:\n", path.display()).as_bytes());
        }
        for e in guard.list_dir(p)? {
            if !all && e.name.starts_with('.') {
                continue;
            }
            let mark = match e.kind {
                FileKind::Dir => "/",
                FileKind::File => "",
                _ => "@",
            };
            let size = if long { format!("{:>12}  ", e.len) } else { String::new() };
            if !out.push(format!("{size}{}{mark}\n", e.name).as_bytes()) {
                return Ok(());
            }
        }
    }
    Ok(())
}

fn head_tail(files: &mut Files<'_>, args: &[&str], head: bool, out: &mut Sink) -> Result<()> {
    let (flags, paths) = options(args, &[], &["-n"])?;
    need(&paths)?;
    let n = flags.last().map_or(Ok(10), |(_, v)| number(v))?;
    for p in paths {
        if n == 0 {
            files.guard.open_read(p)?;
        } else if head {
            let mut left = n;
            files.read(p, |piece| {
                let mut end = piece.len();
                for (at, _) in piece.iter().enumerate().filter(|(_, b)| **b == b'\n') {
                    left -= 1;
                    if left == 0 {
                        end = at + 1;
                        break;
                    }
                }
                out.push(&piece[..end]) && left > 0
            })?;
        } else {
            tail(files, p, n, out)?;
        }
        if out.full {
            break;
        }
    }
    Ok(())
}

/// Keeps only the last `n` lines while reading, and never more than fits the output.
fn tail(files: &mut Files<'_>, path: &str, n: usize, out: &mut Sink) -> Result<()> {
    let mut lines: VecDeque<Vec<u8>> = VecDeque::from([vec![]]);
    let (mut held, mut cut) = (0, false);
    files.read(path, |piece| {
        for part in piece.split_inclusive(|b| *b == b'\n') {
            if lines.back().is_some_and(|l| l.ends_with(b"\n")) {
                lines.push_back(vec![]);
            }
            if let Some(last) = lines.back_mut() {
                last.extend_from_slice(part);
                held += part.len();
            }
            while lines.len() > n || (held > MAX_OUTPUT && lines.len() > 1) {
                cut |= lines.len() <= n;
                held -= lines.pop_front().map_or(0, |l| l.len());
            }
            if held > MAX_OUTPUT {
                // One line larger than the whole output: only its end can be shown.
                if let Some(last) = lines.back_mut() {
                    last.drain(..held - MAX_OUTPUT);
                }
                (held, cut) = (MAX_OUTPUT, true);
            }
        }
        true
    })?;
    for l in &lines {
        out.push(l);
    }
    out.full |= cut;
    Ok(())
}

fn wc(files: &mut Files<'_>, args: &[&str], out: &mut Sink) -> Result<()> {
    let (flags, paths) = options(args, &["-l", "-w", "-c"], &[])?;
    need(&paths)?;
    for p in paths {
        let (mut lines, mut words, mut bytes, mut in_word) = (0usize, 0usize, 0usize, false);
        files.read(p, |piece| {
            bytes += piece.len();
            for b in piece {
                lines += usize::from(*b == b'\n');
                words += usize::from(!in_word && !b.is_ascii_whitespace());
                in_word = !b.is_ascii_whitespace();
            }
            true
        })?;
        for (flag, value) in [("-l", lines), ("-w", words), ("-c", bytes)] {
            if flags.is_empty() || flags.iter().any(|(f, _)| *f == flag) {
                out.push(format!("{value:>8}").as_bytes());
            }
        }
        out.push(format!(" {p}\n").as_bytes());
    }
    Ok(())
}

/// `find [dir] [-name TEXT] [-type f|d] [-maxdepth N]`; `-name` matches a quoted `*` pattern.
fn find(guard: &WorkspaceGuard, args: &[&str], out: &mut Sink) -> Result<()> {
    let (flags, paths) = options(args, &[], &["-name", "-type", "-maxdepth"])?;
    let get = |k: &str| flags.iter().rev().find(|(f, _)| *f == k).map(|(_, v)| *v);
    let max_depth = get("-maxdepth").map_or(Ok(32), number)?;
    let kind = match get("-type") {
        None => None,
        Some("f") => Some(FileKind::File),
        Some("d") => Some(FileKind::Dir),
        Some(_) => return fail(ErrorCode::InvalidArgument, "-type accepts f or d"),
    };
    let start = guard.check_read(paths.first().copied().unwrap_or("."))?.display();
    let mut visited = 0;
    let mut stack = vec![(start, 1)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > max_depth {
            continue;
        }
        for e in guard.list_dir(&dir)? {
            visited += 1;
            if visited > MAX_VISITED {
                out.full = true;
                return Ok(());
            }
            let path = e.path.display();
            let wanted =
                get("-name").is_none_or(|n| wildcard(n, &e.name)) && kind.is_none_or(|k| k == e.kind);
            if wanted && !out.push(format!("{path}\n").as_bytes()) {
                return Ok(());
            }
            if e.kind == FileKind::Dir {
                stack.push((path, depth + 1));
            }
        }
    }
    Ok(())
}

/// Matches `*` only; every other character is literal.
fn wildcard(pattern: &str, name: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    let [first, middle @ .., last] = &parts[..] else { return pattern == name };
    let Some(rest) = name.strip_prefix(first) else { return false };
    let Some(mut rest) = rest.strip_suffix(last) else { return false };
    middle.iter().all(|m| match rest.find(m) {
        Some(at) => {
            rest = &rest[at + m.len()..];
            true
        }
        None => false,
    })
}

fn git(guard: &WorkspaceGuard, repo: BoundRepo<'_>, args: &[&str]) -> Result<CommandOutput> {
    let Some((&sub, rest)) = args.split_first() else {
        return fail(ErrorCode::CommandDenied, "use git status, git diff or git log");
    };
    let (fixed, allowed): (&[&str], &[&str]) = match sub {
        "status" => (
            &["--ignore-submodules=all", "--untracked-files=normal"],
            &["-s", "--short", "-b", "--branch", "--porcelain"],
        ),
        "diff" => (
            &["--no-ext-diff", "--no-textconv", "--no-color", "--ignore-submodules=all"],
            &["--stat", "--cached", "--staged", "--name-only", "--name-status"],
        ),
        "log" => (&["--no-color", "--no-ext-diff", "--no-textconv"], &["--oneline", "--stat", "--name-only"]),
        _ => return fail(ErrorCode::CommandDenied, "only git status, git diff and git log are available"),
    };
    let mut argv: Vec<String> = vec![sub.into()];
    argv.extend(fixed.iter().map(|s| (*s).to_owned()));
    let mut count = 50;
    let mut paths = Vec::new();
    let mut it = rest.iter();
    while let Some(&a) = it.next() {
        if a == "--" {
            paths.extend(it.by_ref().copied());
        } else if sub == "log" && a == "-n" {
            count = number(it.next().unwrap_or(&""))?;
        } else if allowed.contains(&a) {
            argv.push(a.into());
        } else if a.starts_with('-') {
            return fail(ErrorCode::CommandDenied, format!("git option {:?} is not available", clip(a, 40)));
        } else if sub != "status" && is_revision(a) && missing(guard, a)? {
            argv.push(a.into());
        } else {
            paths.push(a);
        }
    }
    if sub == "log" {
        argv.push(format!("--max-count={}", count.min(500)));
    }
    let mut specs = Vec::new();
    for p in &paths {
        // Checked by the guard, then passed as a literal so pathspec magic has no effect.
        let path = guard.check_read(p)?;
        missing(guard, p)?;
        specs.push(if path.is_root() { ".".into() } else { format!(":(literal){}", path.display()) });
    }
    if specs.is_empty() {
        specs.push(":/".into());
    }
    specs.extend(GIT_HIDDEN.iter().map(|s| (*s).to_owned()));
    let limits = Limits::new(Duration::from_secs(30), MAX_OUTPUT, 64 * 1024);
    let (out, links) = git_iso::query_workspace(guard, &repo()?, &argv, specs, sub != "log", limits)?;
    let truncated = out.termination == Termination::OutputLimit;
    if !truncated && out.termination != Termination::Exited {
        return Err(out
            .completed("git")
            .err()
            .unwrap_or_else(|| M1Error::new(ErrorCode::Internal, "git stopped")));
    }
    let mut stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if truncated {
        stdout.push_str(TRUNCATED);
    }
    let mut stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if links > 0 {
        stderr.push_str(&format!("{links} tracked symbolic link(s) are not shown\n"));
    }
    Ok(CommandOutput { exit_code: if truncated { 0 } else { out.exit_code.unwrap_or(-1) }, stdout, stderr })
}

/// Whether nothing is there. An entry the guard would not open is an error, as it is for `cat`.
fn missing(guard: &WorkspaceGuard, path: &str) -> Result<bool> {
    match guard.stat(path) {
        Ok(_) => Ok(false),
        Err(e) if e.code() == ErrorCode::PathDenied => Ok(true),
        Err(e) => Err(e),
    }
}

/// Branch, tag, hash or range. Anything path-like that could leave the workspace is refused.
fn is_revision(word: &str) -> bool {
    word.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | '~' | '^' | '@'))
        && !word.starts_with(['/', '.', '~', '-'])
        && !word.contains("../")
        && !word.contains("/..")
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{fs, path::Path, process::Command};

    fn exec(root: &Path, line: &str) -> Result<CommandOutput> {
        let repo = || Ok(git_iso::SourceRepo::identify(root)?.identity().clone());
        super::exec(&WorkspaceGuard::read_only(root)?, &repo, &CommandLine::parse(line)?)
    }

    fn code(root: &Path, line: &str) -> ErrorCode {
        match exec(root, line) {
            Err(e) => e.code(),
            Ok(o) => panic!("{line:?} succeeded: {o:?}"),
        }
    }

    fn out(root: &Path, line: &str) -> String {
        let o = exec(root, line).unwrap_or_else(|e| panic!("{line:?}: {e}"));
        assert_eq!(o.exit_code, 0, "{line}: {}", o.stderr);
        o.stdout
    }

    #[test]
    fn shell_syntax_unknown_programs_and_outside_paths_have_distinct_codes() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(ws.join("src/a.txt"), "一\n二\n三\n").unwrap();
        fs::write(ws.join(".env"), "TOKEN=1").unwrap();
        let marker = dir.path().join("marker");
        fs::write(&marker, "OUTSIDE").unwrap();
        std::os::unix::fs::symlink(&marker, ws.join("src/link")).unwrap();

        for line in [
            "ls | cat",
            "ls; pwd",
            "ls && pwd",
            "echo $HOME",
            "echo `id`",
            "echo $(id)",
            "cat < x",
            "echo x > y",
            "ls *",
            "echo \"$HOME\"",
            "ls\npwd",
            "echo {a,b}",
            "ls &",
            "cat src\\/a.txt",
        ] {
            assert_eq!(code(&ws, line), ErrorCode::ShellDisabled, "{line}");
        }
        for line in [
            "sh -c ls",
            "/bin/sh",
            "python3 x",
            "rm x",
            "curl x",
            "env",
            "git push",
            "git -c a=b status",
            "git diff --no-index a b",
            "git diff --output=x",
            "git log -p",
            "find . -exec rm",
            "find . -delete",
            "ls -R",
        ] {
            assert_eq!(code(&ws, line), ErrorCode::CommandDenied, "{line}");
        }
        for line in [
            "cat /etc/passwd",
            "cat ../marker",
            "cat ~/x",
            "ls /",
            "stat ..",
            "find /",
            "head .env",
            "cat .ENV",
            "git diff -- ../marker",
            "git diff -- /etc/passwd /etc/hosts",
        ] {
            assert_eq!(code(&ws, line), ErrorCode::PathDenied, "{line}");
        }
        assert_eq!(code(&ws, "cat src/link"), ErrorCode::LinkDenied);

        assert_eq!(out(&ws, "echo '你好; $HOME | Wovra'"), "你好; $HOME | Wovra\n");
        assert_eq!(out(&ws, "head -n 1 src/a.txt"), "一\n");
        assert_eq!(out(&ws, "tail -n 1 src/a.txt"), "三\n");
        assert_eq!(out(&ws, "wc -l src/a.txt").trim(), "3 src/a.txt");
        assert_eq!(out(&ws, "ls -a"), "src/\n", "protected names are not listed");
        assert_eq!(out(&ws, "find . -name '*.txt' -type f"), "src/a.txt\n");
        assert_eq!(out(&ws, "pwd").trim(), fs::canonicalize(&ws).unwrap().display().to_string());
    }

    #[test]
    fn git_never_runs_programs_named_by_the_repository() {
        let dir = tempfile::tempdir().unwrap();
        let ws = fs::canonicalize(dir.path()).unwrap().join("ws");
        fs::create_dir(&ws).unwrap();
        let fired = dir.path().join("fired");
        let git = |args: &[&str]| {
            assert!(
                Command::new("git").args(args).current_dir(&ws).output().unwrap().status.success(),
                "{args:?}"
            );
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.name", "t"]);
        git(&["config", "user.email", "t@example.invalid"]);
        fs::write(ws.join(".gitattributes"), "*.txt filter=evil diff=evil\n").unwrap();
        fs::write(ws.join("a.txt"), "one\n").unwrap();
        fs::write(ws.join(".env"), "TOKEN=old\n").unwrap();
        git(&["add", "-A", "-f"]);
        git(&["commit", "-q", "-m", "first"]);

        let touch = format!("touch '{}'; cat", fired.display());
        for key in [
            "filter.evil.clean",
            "filter.evil.smudge",
            "diff.evil.textconv",
            "diff.evil.command",
            "diff.external",
            "core.fsmonitor",
            "core.pager",
            "gpg.program",
        ] {
            git(&["config", key, &touch]);
        }
        git(&["config", "log.showSignature", "true"]);
        fs::write(ws.join("a.txt"), "two\n").unwrap();
        fs::write(ws.join(".env"), "TOKEN=new\n").unwrap();

        assert_eq!(out(&ws, "git status --short"), " M a.txt\n");
        let diff = out(&ws, "git diff");
        assert!(diff.contains("+two") && !diff.contains("TOKEN"), "{diff}");
        assert!(out(&ws, "git diff HEAD -- a.txt").contains("-one"));
        assert!(out(&ws, "git log --oneline").contains("first"));
        assert!(!fired.exists(), "repository configuration started a program");
    }

    fn repo(ws: &Path) -> impl Fn(&[&str]) + '_ {
        fs::create_dir_all(ws.join("d")).unwrap();
        let git = move |args: &[&str]| {
            let id = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"];
            let out = Command::new("git").args(id).args(args).current_dir(ws).output().unwrap();
            assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        };
        git(&["init", "-q", "-b", "main"]);
        fs::write(ws.join("a.txt"), "one\n").unwrap();
        fs::write(ws.join("d/b.txt"), "one\n").unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-q", "-m", "first"]);
        git
    }

    /// Whatever `cat` refuses, `git diff` and `git status` refuse with the same code.
    #[test]
    fn git_and_cat_refuse_the_same_files() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let ws = base.join("ws");
        let git = repo(&ws);
        let outside = base.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("b.txt"), "NON_SENSITIVE_MARKER\n").unwrap();
        let file = ws.join("d/b.txt");

        let refused = |code_: ErrorCode| {
            for line in [
                "cat d/b.txt",
                "git diff",
                "git diff -- d/b.txt",
                "git diff d/b.txt",
                "git diff HEAD",
                "git status",
            ] {
                assert_eq!(code(&ws, line), code_, "{line}");
            }
        };
        fs::remove_file(&file).unwrap();
        fs::hard_link(outside.join("b.txt"), &file).unwrap();
        refused(ErrorCode::LinkDenied);
        fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(outside.join("b.txt"), &file).unwrap();
        refused(ErrorCode::LinkDenied);
        fs::remove_file(&file).unwrap();
        fs::remove_dir(ws.join("d")).unwrap();
        std::os::unix::fs::symlink(&outside, ws.join("d")).unwrap();
        refused(ErrorCode::LinkDenied);
        fs::remove_file(ws.join("d")).unwrap();
        fs::create_dir(ws.join("d")).unwrap();
        assert!(Command::new("mkfifo").arg(&file).status().unwrap().success());
        refused(ErrorCode::SpecialFileDenied);
        fs::remove_file(&file).unwrap();
        assert!(out(&ws, "git diff").contains("-one"), "a deleted file is an ordinary change");
        assert!(out(&ws, "git log --oneline").contains("first"), "history does not depend on the files");

        // A link that is itself tracked is left out and mentioned.
        std::os::unix::fs::symlink("a.txt", ws.join("link")).unwrap();
        git(&["add", "link"]);
        fs::write(ws.join("a.txt"), "two\n").unwrap();
        let o = exec(&ws, "git diff HEAD").unwrap();
        assert!(o.stdout.contains("+two") && !o.stdout.contains("link"), "{}", o.stdout);
        assert!(o.stderr.contains("1 tracked symbolic link"), "{}", o.stderr);
        assert_eq!(code(&ws, "git diff link"), ErrorCode::LinkDenied);
    }

    #[test]
    fn a_replaced_root_or_repository_is_refused_by_every_tool() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let (ws, other) = (base.join("ws"), base.join("other"));
        let _ = repo(&ws);
        let _ = repo(&other);
        let guard = WorkspaceGuard::read_only(&ws).unwrap();
        let identity = git_iso::SourceRepo::open(&ws).unwrap().identity().clone();
        let run = |line: &str| super::exec(&guard, &|| Ok(identity.clone()), &CommandLine::parse(line)?);
        assert!(run("git log").unwrap().stdout.contains("first"));

        // The same root now holds another repository.
        fs::rename(ws.join(".git"), base.join("git-a")).unwrap();
        fs::rename(other.join(".git"), ws.join(".git")).unwrap();
        for line in
            ["git log", "git status", "git diff", "\"git\" log", "'git' status", "g'i't diff", " gi\"t\" log"]
        {
            assert_eq!(run(line).unwrap_err().code(), ErrorCode::RepoIdentityMismatch, "{line}");
        }
        fs::rename(ws.join(".git"), other.join(".git")).unwrap();
        fs::rename(base.join("git-a"), ws.join(".git")).unwrap();
        run("git status").unwrap();

        // The path now leads to another directory, by a link or by a plain rename.
        fs::rename(&ws, base.join("moved")).unwrap();
        std::os::unix::fs::symlink(&other, &ws).unwrap();
        let all = ["cat a.txt", "ls", "stat a.txt", "find .", "git diff", "git status", "git log"];
        for line in all {
            assert_eq!(run(line).unwrap_err().code(), ErrorCode::WorkspaceBindingMismatch, "{line}");
        }
        fs::remove_file(&ws).unwrap();
        fs::rename(&other, &ws).unwrap();
        for line in all {
            assert_eq!(run(line).unwrap_err().code(), ErrorCode::WorkspaceBindingMismatch, "{line}");
        }
    }

    /// Git reads the file after our check. A change in between voids the answer.
    #[test]
    fn a_file_swapped_while_git_runs_voids_its_output() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let ws = base.join("ws");
        let _ = repo(&ws);
        fs::write(base.join("outside"), "NON_SENSITIVE_MARKER\n").unwrap();
        let (file, outside) = (ws.join("a.txt"), base.join("outside"));
        let _fault = crate::fault::Fault::set("git.after_check", &ws.display().to_string(), move || {
            fs::remove_file(&file).unwrap();
            fs::hard_link(&outside, &file).unwrap();
            Ok(())
        });
        assert_eq!(code(&ws, "git diff"), ErrorCode::LinkDenied);
    }

    #[test]
    fn limits_apply_while_reading() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path();
        fs::write(ws.join("big"), "0123456789abcde\n".repeat(200_000)).unwrap(); // 3.2 MB
        fs::write(ws.join("flat"), "x".repeat(MAX_OUTPUT + 10)).unwrap();
        for line in ["cat big big big", "head -n 100000 big", "tail -n 100000 big", "tail -n 1 flat"] {
            let o = out(ws, line);
            assert!(o.ends_with(TRUNCATED) && o.len() <= MAX_OUTPUT + TRUNCATED.len(), "{line}: {}", o.len());
        }
        // The files stop being read once the output is full, so the read budget is not touched.
        out(ws, &format!("cat{}", " big".repeat(50)));
        assert_eq!(code(ws, &format!("wc{}", " big".repeat(6))), ErrorCode::ProcessOutputLimit);
        assert_eq!(
            out(ws, "wc big").split_whitespace().take(3).collect::<Vec<_>>(),
            ["200000", "200000", "3200000"]
        );
        assert_eq!(out(ws, "head -n 2 big"), "0123456789abcde\n".repeat(2));
        assert_eq!(out(ws, "tail -n 2 big"), "0123456789abcde\n".repeat(2));
        assert_eq!(code(ws, &format!("cat{}", " big".repeat(MAX_ARGS))), ErrorCode::InvalidArgument);
        assert_eq!(code(ws, &format!("echo {}", "x".repeat(MAX_LINE))), ErrorCode::InvalidArgument);
    }
}
