//! Codex: `sessions/<date>/rollout-*.jsonl` and `archived_sessions`. The same conversation is
//! written down there twice, as what the model got (`response_item`) and as what the user saw
//! (`event_msg`); how much of either differs between versions, also within one log. So all of it
//! is read, and what is there twice is told by its turn, its ID and its text.

use crate::{
    ImportedSession, Selection, SourceApp, SourceReport,
    build::{Builder, Change, Meta, changes_of, clip, safe_id, text_of},
    source::{Root, time_ms},
};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

pub fn read(
    source: &Root,
    root: &Path,
    wanted: &Selection,
    report: &mut SourceReport,
    each: &mut dyn FnMut(ImportedSession),
) {
    report.mapped(&[
        ("session_meta.id", "external_id"),
        ("session_meta.cwd", "project_path"),
        ("session_meta.git.branch", "branch"),
        ("turn_context.model / session_meta.model", "origin_model"),
        ("session_index.thread_name / history.text", "title"),
        ("timestamp", "created_at_ms / updated_at_ms"),
        ("user_message", "user"),
        ("message[assistant]", "assistant"),
        ("reasoning.summary", "thinking"),
        ("function_call / exec_command / apply_patch", "tool_call_summary / diff_summary"),
    ]);
    report.field_mapping.schemas.insert("codex-rollout-jsonl".into());
    let is_log = |n: &str| n.starts_with("rollout-") && n.ends_with(".jsonl");
    let logs = if root.is_file() {
        vec![root.to_owned()]
    } else {
        let mut logs = vec![];
        for part in ["sessions", "archived_sessions"] {
            let dir = root.join(part);
            if source.has(&dir) && !source.is_dir(&dir) {
                report.warn(format!("{part}: it is no directory of this source; links are not followed"));
            }
            logs.extend(source.files(&dir, 6, &is_log));
        }
        if logs.is_empty() { source.files(root, 6, &is_log) } else { logs }
    };
    let packed = source.files(root, 6, &|n| n.starts_with("rollout-") && n.ends_with(".zst")).len();
    if packed > 0 {
        report.warn(format!("{packed} compressed sessions are not read"));
    }
    let titles = titles(source, report);
    for file in logs {
        session(source, &file, &titles, wanted, report, each);
    }
}

/// Names of sessions, and what was typed first in those that have none.
fn titles(source: &Root, report: &mut SourceReport) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (name, id, title) in
        [("session_index.jsonl", "id", "thread_name"), ("history.jsonl", "session_id", "text")]
    {
        let file = source.dir().join(name);
        if !source.has(&file) {
            continue;
        }
        let mut here: HashMap<String, String> = HashMap::new();
        let read = source.lines(&file, |n, line| {
            let Some(v) = line.and_then(|l| serde_json::from_str::<Value>(l).ok()) else {
                return report.warn(format!("{name}: line {n} cannot be read and is skipped"));
            };
            if let (Some(id), Some(title)) = (v[id].as_str(), v[title].as_str()) {
                // A name is the latest one; of what was typed, the first counts.
                if name == "session_index.jsonl" || !here.contains_key(id) {
                    here.insert(id.into(), title.into());
                }
            }
        });
        if let Err(e) = read {
            report.warn(format!("{name}: {e}"));
        }
        for (id, title) in here {
            out.entry(id).or_insert(title);
        }
    }
    out
}

/// Where something in a log comes from.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum From {
    /// `item_completed`, what the newest versions write.
    Item,
    Event,
    Response,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Kind {
    User,
    Assistant,
    Thinking,
}

enum What {
    /// The text in its parts: some write them down together and some one by one.
    Text(Kind, Vec<String>),
    Call {
        name: String,
        input: Value,
    },
    Result {
        text: String,
        failed: Option<bool>,
        /// It is in the same line as its call, which is the entry before.
        is_own: bool,
    },
    /// Of files. None if the change was refused.
    Changes(Vec<Change>),
    Model(String),
}

/// Something in a log.
struct Entry {
    from: From,
    at: Option<u64>,
    /// The turn it belongs to, if the log gives turns names.
    turn: Option<String>,
    /// Whether it says so itself, and not only by where it is in the log.
    is_sure: bool,
    /// It names a turn that was never seen to begin. It is only where it was written down.
    is_lost: bool,
    /// Which part of the log it is in. A new one begins with every turn, named or not.
    section: usize,
    /// Its own name, or that of the call it is about.
    id: Option<String>,
    /// Of a message of the user: which one it is, in which group of them.
    asked: Asked,
    what: What,
}

/// The same message may be there from several places. All of them have the same number then.
#[derive(Clone, Copy, Default)]
struct Asked {
    group: usize,
    message: usize,
}

/// Messages with the same text: how often each place has it, and the number of each message with
/// the entry it came with first.
#[derive(Default)]
struct Same {
    counts: [usize; 3],
    all: Vec<(usize, usize)>,
}

/// Messages of the user with nothing by the engine in between. Only within such a group can one
/// be there again from another place; what comes later was said once more. This decides both
/// where a turn begins and what is there twice.
#[derive(Default)]
struct Group {
    number: usize,
    is_open: bool,
    /// The turn it is known to be of, and whether one of the messages says so itself. The log may
    /// have forgotten its turn since.
    turn: Option<(String, bool)>,
    texts: HashMap<String, Same>,
    /// Some versions begin to count anew in every turn.
    ids: HashMap<(String, Result<String, usize>), usize>,
    messages: usize,
}

impl Entry {
    fn is_text(&self, kind: Kind) -> bool {
        matches!(&self.what, What::Text(k, _) if *k == kind)
    }

    fn is_tool(&self) -> bool {
        matches!(self.what, What::Call { .. } | What::Changes(_))
    }
}

/// A log while it is read.
struct Log<'a> {
    entries: Vec<Entry>,
    turn: Option<String>,
    /// How many entries there were when it began.
    turn_from: usize,
    /// Whether the engine did something in this part of the log, and whether it has what the
    /// user typed, and not only what the model got.
    has_begun: bool,
    has_typed: bool,
    group: Group,
    section: usize,
    /// The turns there were, and the parts of the log that began with them.
    turns: HashMap<String, usize>,
    /// The turn there was until the user said something that names none.
    left: Option<String>,
    /// The turn that the line which is read names itself, and its part of the log if it is known.
    own: Option<(String, Option<usize>)>,
    at: Option<u64>,
    /// Calls that have not ended yet, each with its turn, or with its part of the log without one.
    called: HashMap<String, HashSet<Result<String, usize>>>,
    report: &'a mut SourceReport,
}

impl Group {
    /// Whether it can have a message of this turn. It can get its name late, but only one.
    fn may_be_of(&self, turn: &str) -> bool {
        self.turn.as_ref().is_none_or(|(own, _)| own == turn)
    }
}

impl Log<'_> {
    /// The turn and the part of the log of the line that is read.
    fn place(&self) -> (Option<String>, usize) {
        match &self.own {
            Some((turn, section)) => (Some(turn.clone()), section.unwrap_or(self.section)),
            None => (self.turn.clone(), self.section),
        }
    }

    /// Finds the turn of a line, and whether it is another one than that of the line before.
    fn begin(&mut self, turn: &str, p: &Value, is_mark: bool) {
        let starts = starts(p);
        // Something late of an earlier turn says nothing about where the log is now.
        // It only goes on if nothing but a message of the user came in between.
        let goes_on = self.turn.is_none() && self.left.as_deref() == Some(turn);
        let begins = is_mark || (goes_on || !self.turns.contains_key(turn)) && starts.is_some();
        if !begins || self.turn.as_deref() == Some(turn) {
            return;
        }
        // The lines before may have been of this turn without saying so. A message of the user
        // after what an engine did begins another one.
        let is_same = !is_mark && self.turn.is_none() && !(starts == Some(Kind::User) && self.has_begun);
        if !is_same {
            // What was said in another turn was said for that one. A message that is there before
            // any turn has a name may be the first one of this.
            self.group.is_open &= self.turn.is_none() && self.group.may_be_of(turn);
            self.next_part(self.entries.len());
        }
        if self.group.is_open {
            self.group.turn.get_or_insert_with(|| (turn.to_owned(), false));
        }
        self.left = None;
        self.turn = Some(turn.to_owned());
        self.turns.insert(turn.to_owned(), self.section);
    }

    /// Another part of the log begins with the entry `from`.
    fn next_part(&mut self, from: usize) {
        self.turn_from = from;
        self.section += 1;
        (self.has_begun, self.has_typed) = (false, false);
    }

    /// The user says something. After what the engine did that is another turn, also if nothing
    /// else says so. The turns before keep their parts.
    fn asks(&mut self, from: From, id: Option<&str>, text: &str) -> Asked {
        let (turn, section) = self.place();
        let g = &mut self.group;
        if !g.is_open || turn.as_ref().is_some_and(|t| !g.may_be_of(t)) {
            *g = Group { number: g.number + 1, is_open: true, messages: g.messages, ..Group::default() };
        }
        let group = g.number;
        let id = id.filter(|id| !id.is_empty()).map(|id| (id.to_owned(), turn.ok_or(section)));
        if let Some(&message) = id.as_ref().and_then(|id| g.ids.get(id)) {
            return Asked { group, message };
        }
        let Same { counts, all } = g.texts.entry(words(text)).or_default();
        let nth = counts[from as usize];
        counts[from as usize] += 1;
        let is_copy = nth < all.len();
        if !is_copy {
            g.messages += 1;
            all.push((g.messages, self.entries.len()));
        }
        let (message, at) = all[nth];
        g.ids.extend(id.map(|id| (id, message)));

        // If the turn has what the user typed, then what only the model got is by the program. If
        // it is not, what was typed follows, and says so for both.
        let may_be_program = from == From::Response && self.turn.is_some() && self.has_typed;
        if self.own.is_none() && self.has_begun && !may_be_program {
            self.next_part(at);
            self.left = self.turn.take();
            for e in self.entries[at..].iter_mut().filter(|e| !e.is_sure) {
                (e.turn, e.section) = (None, self.section);
            }
            self.group.turn.take_if(|(_, is_sure)| !*is_sure);
        }
        match (&self.own, &self.turn) {
            (Some((turn, _)), _) => self.group.turn = Some((turn.clone(), true)),
            (None, Some(turn)) => _ = self.group.turn.get_or_insert_with(|| (turn.clone(), false)),
            (None, None) => {}
        }
        self.has_typed |= from != From::Response;
        Asked { group, message }
    }

    /// Whether the call that ends now was written down when it began: in the same turn, or beside
    /// it in the same part of the log.
    fn ends(&mut self, id: &str) -> bool {
        let (turn, section) = self.place();
        let Some(open) = self.called.get_mut(id) else { return false };
        turn.is_some_and(|t| open.remove(&Ok(t))) || open.remove(&Err(section))
    }

    fn add(&mut self, from: From, id: Option<&str>, what: What) {
        let asked = match &what {
            What::Text(Kind::User, parts) => self.asks(from, id, &parts.join("\n")),
            _ => Asked::default(),
        };
        if !matches!(what, What::Model(_) | What::Text(Kind::User, _)) {
            self.has_begun = true;
            self.group.is_open = false;
        }
        let (turn, section) = self.place();
        let id = id.filter(|id| !id.is_empty());
        if let (What::Call { .. }, Some(id)) = (&what, id) {
            let place = turn.clone().ok_or(section);
            self.called.entry(id.to_owned()).or_default().insert(place);
        }
        self.entries.push(Entry {
            from,
            at: self.at,
            turn,
            is_sure: self.own.is_some(),
            is_lost: self.own.as_ref().is_some_and(|(_, section)| section.is_none()),
            section,
            id: id.map(str::to_owned),
            asked,
            what,
        });
    }

    fn say(&mut self, from: From, kind: Kind, id: Option<&str>, text: Vec<String>) {
        let text: Vec<_> = text.into_iter().filter(|t| !t.trim().is_empty()).collect();
        if !text.is_empty() {
            self.add(from, id, What::Text(kind, text));
        }
    }
}

/// Whether a line is the first there can be of a turn, and as what. The end of something is not:
/// it may be of any turn before.
fn starts(p: &Value) -> Option<Kind> {
    let of_item = |p: &Value| match p["item"]["type"].as_str()? {
        "UserMessage" => Some(Kind::User),
        "AgentMessage" => Some(Kind::Assistant),
        "Reasoning" => Some(Kind::Thinking),
        _ => None,
    };
    match p["type"].as_str()? {
        "user_message" => Some(Kind::User),
        "message" => match p["role"].as_str()? {
            "user" => Some(Kind::User),
            "assistant" => Some(Kind::Assistant),
            _ => None,
        },
        "agent_message" => Some(Kind::Assistant),
        "agent_reasoning" | "reasoning" => Some(Kind::Thinking),
        "function_call" | "custom_tool_call" | "local_shell_call" | "web_search_call"
        | "exec_command_begin" => Some(Kind::Assistant),
        "item_completed" => of_item(p),
        _ => None,
    }
}

/// Texts that were taken over, to recognize them when they come again from another place.
#[derive(Default)]
struct Said {
    /// Some versions begin to count anew in every turn.
    ids: HashSet<(Kind, String, Result<String, usize>)>,
    texts: HashMap<(Kind, String), Vec<Once>>,
}

struct Once {
    from: From,
    turn: Option<String>,
    /// Texts can only be the same within one of these.
    part: usize,
    /// Where else it was found.
    again: Vec<From>,
}

/// A text without how it is broken into lines.
fn words(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

impl Said {
    /// Whether `text` was there already, in the same turn and from another place. What the same
    /// place says twice was said twice.
    fn repeats(&mut self, kind: Kind, text: &str, e: &Entry, part: usize) -> bool {
        let all = self.texts.entry((kind, words(text))).or_default();
        let same_turn = |o: &Once| match (&o.turn, &e.turn) {
            (Some(a), Some(b)) => a == b,
            _ => o.part == part,
        };
        let recent = all.iter().rposition(|o| !same_turn(o)).map_or(0, |i| i + 1);
        match all[recent..].iter_mut().find(|o| o.from != e.from && !o.again.contains(&e.from)) {
            Some(o) => {
                o.again.push(e.from);
                true
            }
            None => {
                all.push(Once { from: e.from, turn: e.turn.clone(), part, again: vec![] });
                false
            }
        }
    }
}

/// A call with everything the log has about it.
struct Call {
    turn: Option<String>,
    section: usize,
    /// The places that have it.
    from: Vec<From>,
    /// Where in the log it was made. That stays, whatever is known of it later.
    at: usize,
    /// Which entry knows best what it was.
    best: usize,
    results: Vec<usize>,
    /// The places that have a result.
    ended: Vec<From>,
    text: Option<(From, String)>,
    failed: Option<bool>,
    /// The log says itself that this very call did what it should.
    is_done: bool,
    /// It cannot be told which of several calls with this ID a result was about.
    is_unclear: bool,
}

impl Call {
    fn is_near(&self, e: &Entry) -> bool {
        match (&self.turn, &e.turn) {
            (Some(a), Some(b)) => a == b,
            _ => self.section == e.section,
        }
    }

    fn is_open(&self) -> bool {
        self.results.is_empty() && !self.is_done
    }
}

/// How many of the latest calls with the same ID a result may be about.
const SAME_ID: usize = 64;

/// The call a result is about, of those with its ID. One that names its turn is about a call of
/// that turn, however late it comes. Of others it is only known where they are: that is the
/// first guess, and if there is more than one possible call, nothing is said about any of them.
/// A result is never about a call of another turn or part of the log: the line with its own call
/// may be missing.
fn call_of(e: &Entry, failed: bool, ids: &[usize], calls: &mut [Call]) -> Option<usize> {
    let mut all: Vec<usize> = ids[ids.len().saturating_sub(SAME_ID)..].to_vec();
    if e.is_sure {
        let is_in_turn = |c: &usize| calls[*c].turn == e.turn;
        if all.iter().any(is_in_turn) {
            all.retain(is_in_turn);
        } else {
            // Not every line names its turn. Those beside it are of the same one.
            all.retain(|&c| calls[c].turn.is_none() && calls[c].section == e.section);
            if all.len() != 1 {
                return None;
            }
        }
    }
    let open: Vec<usize> =
        all.iter().copied().filter(|&c| calls[c].is_open() && !calls[c].is_unclear).collect();
    // What has worked for certain did not fail too, if another call may have.
    let near = |c: &Call| c.is_near(e) && !(failed && c.is_done && !open.is_empty());
    let chosen = all
        .iter()
        .copied()
        .rfind(|&c| near(&calls[c]) && !calls[c].ended.contains(&e.from))
        .or_else(|| all.iter().copied().rfind(|&c| near(&calls[c])))?;
    if open.contains(&chosen) && open.len() > 1 {
        open.iter().for_each(|&c| calls[c].is_unclear = true);
    }
    Some(chosen)
}

/// Puts calls together with what came of them, before anything is said about either. An ID
/// counts within its turn, or its part of the log if turns have no names. Returns for every
/// entry which call it is about, and how many results are about none that is known. Those are
/// taken out.
fn calls_of(entries: &mut [Entry]) -> (Vec<Call>, Vec<Option<usize>>, usize) {
    let mut calls: Vec<Call> = vec![];
    let mut by_id: HashMap<&str, Vec<usize>> = HashMap::new();
    let (mut about, mut lost, mut unplaced) = (vec![None; entries.len()], 0, vec![]);
    // If there is only one part, everything is of that.
    let said = || entries.iter().filter(|e| !matches!(e.what, What::Model(_)));
    let is_alone = said().all(|e| said().next().is_some_and(|f| f.section == e.section))
        && said().filter_map(|e| e.turn.as_ref()).collect::<HashSet<_>>().len() < 2;
    for (i, e) in entries.iter().enumerate() {
        let id = e.id.as_deref();
        if e.is_lost && !is_alone && e.is_tool() {
            // It is not of the turn it is in only because that is the latest one.
            let ids = id.and_then(|id| by_id.get(id)).map_or(&[][..], |ids| &ids[..]);
            let beside = ids.iter().filter(|&&c| calls[c].turn.is_none() && calls[c].section == e.section);
            if beside.take(2).count() != 1 {
                unplaced.push(i);
                // Its result is the next one, and counts for both.
                let is_next = |n: &Entry| matches!(n.what, What::Result { is_own: true, .. });
                lost += usize::from(!entries.get(i + 1).is_some_and(is_next));
                continue;
            }
        }
        let Some(id) = id else { continue };
        let ids = by_id.entry(id).or_default();
        match &e.what {
            What::Call { .. } | What::Changes(_) => {
                // The same call from another place. The same place says a call once.
                let known = ids.iter().rev().take(SAME_ID).copied();
                let known =
                    known.into_iter().find(|&c| calls[c].is_near(e) && !calls[c].from.contains(&e.from));
                let n = known.unwrap_or(calls.len());
                if let Some(c) = known.map(|c| &mut calls[c]) {
                    if c.from.iter().all(|f| e.from < *f) {
                        c.best = i;
                    }
                    c.from.push(e.from);
                } else {
                    calls.push(Call {
                        turn: e.turn.clone(),
                        section: e.section,
                        from: vec![e.from],
                        at: i,
                        best: i,
                        results: vec![],
                        ended: vec![],
                        text: None,
                        failed: None,
                        is_done: false,
                        is_unclear: false,
                    });
                    ids.push(n);
                }
                if let What::Changes(all) = &e.what {
                    calls[n].is_done |= !all.is_empty();
                    if all.is_empty() {
                        calls[n].failed = Some(true);
                    }
                }
                about[i] = Some(n);
            }
            What::Result { text, failed, is_own } => {
                let call = if *is_own {
                    i.checked_sub(1).and_then(|i| about[i])
                } else {
                    call_of(e, *failed == Some(true), ids, &mut calls)
                };
                let Some(n) = call else {
                    lost += 1;
                    continue;
                };
                let c = &mut calls[n];
                c.results.push(i);
                c.ended.push(e.from);
                if !text.trim().is_empty() && c.text.as_ref().is_none_or(|(from, _)| e.from <= *from) {
                    c.text = Some((e.from, text.clone()));
                }
                // One place that says it failed is enough.
                if *failed == Some(true) || c.failed.is_none() {
                    c.failed = *failed;
                }
                c.is_done |= e.is_sure && !c.is_unclear && *failed == Some(false);
                about[i] = Some(n);
            }
            _ => {}
        }
    }
    for i in unplaced {
        entries[i].what = What::Result { text: String::new(), failed: None, is_own: false };
    }
    (calls, about, lost)
}

/// Takes out what is there more than once, in each turn for itself. Also returns how many
/// results are about no call that is known.
fn once_each(mut entries: Vec<Entry>, report: &mut SourceReport) -> (Vec<Entry>, usize) {
    // What comes late and names its turn belongs there, and not where it was written down.
    entries.sort_by_key(|e| e.section);
    // Turns that have the user's words as they were typed. In those, whatever else is in the
    // user's place for the model was put there by the program.
    let mut typed: HashMap<String, HashSet<String>> = HashMap::new();
    for e in entries.iter().filter(|e| e.from != From::Response) {
        if let (What::Text(Kind::User, parts), Some(turn)) = (&e.what, &e.turn) {
            typed.entry(turn.clone()).or_default().extend(parts.iter().map(|t| words(t)));
        }
    }
    let (calls, about, lost) = calls_of(&mut entries);
    for c in calls.iter().filter(|c| c.best != c.at) {
        // Its place is where it was made, what is said of it is from the one that knows best.
        let what = std::mem::replace(&mut entries[c.best].what, What::Changes(vec![]));
        (entries[c.at].what, entries[c.at].from) = (what, entries[c.best].from);
    }
    let at: Vec<Option<u64>> = entries.iter().map(|e| e.at).collect();

    let mut said = Said::default();
    let mut asked: HashSet<usize> = HashSet::new();
    // The messages of the user that all of this follows.
    let mut round = 0;
    let mut out: Vec<(usize, Entry)> = vec![];
    let mut own_tools: HashSet<usize> = HashSet::new();
    for (i, mut e) in entries.into_iter().enumerate() {
        let keep = match &e.what {
            What::Model(_) => true,
            What::Call { .. } => about[i].is_none_or(|c| calls[c].at == i),
            What::Changes(_) => about[i].is_none_or(|c| calls[c].at == i && calls[c].failed != Some(true)),
            // Passed on with its call.
            What::Result { .. } => false,
            What::Text(kind, parts) => {
                let kind = *kind;
                let turn = e.turn.as_ref().filter(|_| kind == Kind::User && e.from == From::Response);
                let new: Vec<String> = if let Some(typed) = turn.and_then(|t| typed.get(t)) {
                    if parts.iter().any(|t| !typed.contains(&words(t))) {
                        report.ignored("message: user, put in by the program");
                    }
                    vec![]
                } else if kind == Kind::User {
                    if asked.insert(e.asked.message) { parts.clone() } else { vec![] }
                } else if e.id.as_ref().is_some_and(|id| {
                    let turn = e.turn.clone().ok_or(e.section);
                    !said.ids.insert((kind, id.clone(), turn))
                }) {
                    vec![]
                } else {
                    parts.iter().filter(|t| !said.repeats(kind, t, &e, round)).cloned().collect()
                };
                let keep = !new.is_empty();
                e.what = What::Text(kind, new);
                keep
            }
        };
        if keep {
            if e.is_text(Kind::User) {
                round = e.asked.group;
            }
            if e.is_tool() && e.from != From::Response {
                own_tools.insert(round);
            }
            let result = about[i].filter(|c| !calls[*c].results.is_empty() && !calls[*c].is_unclear);
            let result = result.map(|c| {
                let id = format!("call-{c}");
                e.id = Some(id.clone());
                let (c, text) = (&calls[c], calls[c].text.as_ref().map(|(_, t)| t.clone()));
                let what = What::Result { text: text.unwrap_or_default(), failed: c.failed, is_own: true };
                (c.results.iter().map(|r| at[*r]).max().flatten(), id, what)
            });
            if about[i].is_some_and(|c| calls[c].is_unclear) {
                // There is no use in waiting for its result.
                e.id = None;
            }
            let (from, turn, is_sure, is_lost, section, asked) =
                (e.from, e.turn.clone(), e.is_sure, e.is_lost, e.section, e.asked);
            out.push((round, e));
            if let Some((at, id, what)) = result {
                out.push((
                    round,
                    Entry { from, at, turn, is_sure, is_lost, section, id: Some(id), asked, what },
                ));
            }
        }
    }
    // The newest versions have the model write a program that calls the tools. If those are
    // there themselves, the program says nothing more.
    let is_program = |e: &Entry| {
        e.from == From::Response
            && matches!(&e.what, What::Call { name, .. } if name == "exec" || name == "wait")
    };
    out.retain(|(round, e)| !(is_program(e) && own_tools.contains(round)));
    (out.into_iter().map(|(_, e)| e).collect(), lost)
}

fn session(
    source: &Root,
    file: &Path,
    titles: &HashMap<String, String>,
    wanted: &Selection,
    report: &mut SourceReport,
    each: &mut dyn FnMut(ImportedSession),
) {
    // `rollout-<time>-<uuid>.jsonl`
    let stem = file.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    let named = stem.get(stem.len().saturating_sub(36)..).filter(|id| id.matches('-').count() == 4);
    if named.is_some_and(|id| wanted.excludes(SourceApp::Codex, &safe_id(id))) {
        return;
    }
    let mut meta: Option<Value> = None;
    let mut cwd = None;
    let mut log = Log {
        entries: vec![],
        turn: None,
        turn_from: 0,
        has_begun: false,
        has_typed: false,
        group: Group::default(),
        section: 0,
        turns: HashMap::new(),
        left: None,
        own: None,
        at: None,
        called: HashMap::new(),
        report: &mut *report,
    };
    let mut damaged = vec![];
    let read = source.lines(file, |n, line| {
        let Some(v) = line.and_then(|l| serde_json::from_str::<Value>(l).ok()).filter(Value::is_object)
        else {
            damaged.push(n);
            return;
        };
        log.at = time_ms(&v["timestamp"]);
        let kind = v["type"].as_str().unwrap_or_default();
        let p = &v["payload"];
        let mark = p["type"].as_str().unwrap_or_default();
        let ended = matches!(mark, "task_complete" | "turn_complete" | "turn_aborted");
        let is_mark = matches!(mark, "task_started" | "turn_started") || kind == "turn_context";
        // Some lines say it in one place and some in the other.
        let nested = &p["internal_chat_message_metadata_passthrough"]["turn_id"];
        let named = [&p["turn_id"], nested].into_iter().find_map(|t| t.as_str().filter(|t| !t.is_empty()));
        log.own = None;
        if matches!(mark, "task_started" | "turn_started")
            && named.is_none_or(|t| log.turn.as_deref() != Some(t))
        {
            log.group.is_open = false;
        }
        match named.filter(|_| !ended) {
            Some(turn) => log.begin(turn, p, is_mark),
            None => {
                // The end of a turn that is not the current one, or not any more, ends nothing.
                let is_other = named.is_some_and(|n| match &log.turn {
                    Some(turn) => turn != n,
                    None => log.turns.get(n).is_some_and(|section| *section != log.section),
                });
                if ended && !is_other
                    || matches!(mark, "task_started" | "turn_started")
                    || kind == "turn_context" && log.entries.len() > log.turn_from
                {
                    // Another turn, by a version that gives them no names.
                    log.group.is_open &= !ended;
                    (log.turn, log.left) = (None, None);
                    log.next_part(log.entries.len());
                }
            }
        }
        log.own = named.map(|t| (t.to_owned(), log.turns.get(t).copied()));
        match (kind, p.is_object()) {
            // Only the first is its own. A session that began as a copy has those of the others.
            ("session_meta", true) => _ = meta.get_or_insert_with(|| p.clone()),
            ("turn_context", true) => {
                cwd = cwd.take().or_else(|| p["cwd"].as_str().map(str::to_owned));
                if let Some(m) = p["model"].as_str() {
                    log.add(From::Item, None, What::Model(m.into()));
                }
            }
            ("response_item", true) => response(p, &mut log),
            ("event_msg", true) => event(p, &mut log),
            // The first versions wrote the items themselves, after a line about the session.
            ("", false) if meta.is_none() && v["id"].is_string() => meta = Some(v),
            (_, false) if !kind.is_empty() => response(&v, &mut log),
            _ => log.report.ignored(&format!("record: {kind}")),
        }
    });
    let (mut entries, turns) = (log.entries, log.turns);
    // Turns that got their name only after something had named them.
    for e in entries.iter_mut().filter(|e| e.is_lost) {
        if let Some(section) = e.turn.as_ref().and_then(|t| turns.get(t)) {
            (e.section, e.is_lost) = (*section, false);
        }
    }
    if let Err(e) = read {
        return report.warn(format!("{}: {e}", file.display()));
    }
    let meta = meta.unwrap_or_default();
    // Work an engine gave to another one is part of what that one did.
    if meta["source"].get("subagent").is_some() {
        return report.ignored("session: subagent");
    }
    let mut warnings = vec![];
    if let Some(first) = damaged.first() {
        warnings.push(format!("{} damaged lines are skipped, the first is line {first}", damaged.len()));
        report.warn(format!("{}: {} damaged lines are skipped", file.display(), damaged.len()));
    }

    let field = |v: &Value| v.as_str().filter(|s| !s.is_empty()).map(str::to_owned);
    let mut b = Builder::default();
    // Not every version says with each turn what answers it.
    let (mut model, mut latest) = (field(&meta["model"]), None);
    let (entries, lost) = once_each(entries, report);
    if lost > 0 {
        warnings.push(format!("{lost} results belong to no call that is known; they are left out"));
    }
    for Entry { at, id, what, .. } in entries {
        match what {
            What::Model(m) => model = Some(m),
            What::Text(Kind::User, text) => b.user(&text.join("\n"), None, at),
            What::Text(Kind::Assistant, text) => {
                b.assistant(&text.join("\n"), at);
                if let Some(m) = &model {
                    b.model(m);
                    latest = Some(m.clone());
                }
            }
            What::Text(Kind::Thinking, text) => b.thinking(&text.join("\n"), at),
            What::Call { name, input } => b.tool(id.as_deref(), &name, &input, at),
            What::Result { text, failed, .. } => {
                b.result(id.as_deref().unwrap_or_default(), &text, failed, at)
            }
            What::Changes(changes) => changes.iter().for_each(|c| b.change(c, at)),
        }
    }
    // The name of the file is what it was chosen by.
    let id = named.map(str::to_owned).or_else(|| field(&meta["id"])).unwrap_or(stem);
    each(b.finish(
        SourceApp::Codex,
        Meta {
            title: titles.get(&id).cloned(),
            external_id: id,
            project_path: field(&meta["cwd"]).or(cwd),
            created_at_ms: time_ms(&meta["timestamp"]),
            updated_at_ms: Some(source.modified_ms(file)),
            agent: "codex".into(),
            model: latest.or(model),
            branch: field(&meta["git"]["branch"]),
            warnings,
            ..Meta::default()
        },
    ));
}

/// Texts Codex puts in the user's place.
fn is_injected(text: &str) -> bool {
    let t = text.trim_start();
    [
        "<environment_context>",
        "<user_instructions>",
        "<permissions",
        "<turn_aborted>",
        "<skill>",
        "<user_shell_command>",
        "<subagent_notification>",
        "# AGENTS.md instructions",
    ]
    .iter()
    .any(|p| t.starts_with(p))
}

fn parsed(v: &Value) -> Value {
    match v.as_str() {
        Some(s) => serde_json::from_str(s).unwrap_or_else(|_| v.clone()),
        None => v.clone(),
    }
}

/// The texts of a list, or the one there is.
fn parts_of(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().map(text_of).collect(),
        v => vec![text_of(v)],
    }
}

/// Whether a call failed, as its output says: in a field, or in words in some versions.
fn has_failed(output: &Value, text: &str) -> Option<bool> {
    let code = [&output["metadata"]["exit_code"], &output["exit_code"]].into_iter().find_map(Value::as_i64);
    if let Some(code) = code {
        return Some(code != 0);
    }
    if let Some(ok) = output["success"].as_bool() {
        return Some(!ok);
    }
    // What the program says itself comes before what the command wrote.
    let head = || text.lines().take_while(|l| l.trim() != "Output:").take(8);
    let code = head().find_map(|l| {
        let code = ["Exit code: ", "Process exited with code "].iter().find_map(|p| l.trim().strip_prefix(p));
        code?.trim().parse::<i64>().ok()
    });
    if let Some(code) = code {
        return Some(code != 0);
    }
    let start = clip(text.trim_start(), 200).to_lowercase();
    let begins = ["aborted", "error", "failed", "patch rejected", "execution error", "command timed out"];
    let says = ["verification failed", "aborted by user", "rejected by user", "failed to apply"];
    (begins.iter().any(|w| start.starts_with(w)) || says.iter().any(|w| start.contains(w))).then_some(true)
}

fn response(p: &Value, log: &mut Log<'_>) {
    const FROM: From = From::Response;
    let own = p["id"].as_str();
    let id = p["call_id"].as_str().filter(|id| !id.is_empty()).or(own);
    let call = |log: &mut Log<'_>, name: &str, input: Value| {
        log.add(FROM, id, What::Call { name: name.into(), input });
    };
    match p["type"].as_str().unwrap_or_default() {
        "message" => match p["role"].as_str() {
            Some("user") => {
                let parts = p["content"].as_array().into_iter().flatten().map(text_of);
                let text: Vec<_> = parts.filter(|t| !t.is_empty() && !is_injected(t)).collect();
                log.say(FROM, Kind::User, own, vec![text.join("\n")]);
            }
            Some("assistant") => log.say(FROM, Kind::Assistant, own, vec![text_of(&p["content"])]),
            role => log.report.ignored(&format!("message: {}", role.unwrap_or("?"))),
        },
        "reasoning" => log.say(FROM, Kind::Thinking, own, parts_of(&p["summary"])),
        "function_call" | "custom_tool_call" => {
            let input = if p["input"].is_null() { parsed(&p["arguments"]) } else { p["input"].clone() };
            let name = p["name"].as_str().unwrap_or("tool");
            // Old versions ran `apply_patch` in a shell.
            let command = input["command"].as_array().cloned().unwrap_or_default();
            let patch = command.iter().find(|c| c.as_str().is_some_and(|c| c.contains("*** Begin Patch")));
            // Whether it changed anything is up to its result.
            match patch.filter(|p| !changes_of("apply_patch", p).is_empty()) {
                Some(patch) => call(log, "apply_patch", patch.clone()),
                None => call(log, name, input),
            }
        }
        "local_shell_call" => call(log, "shell", p["action"].clone()),
        "web_search_call" => call(log, "web_search", p["action"].clone()),
        "function_call_output" | "custom_tool_call_output" => {
            let output = parsed(&p["output"]);
            if id.is_some() {
                let text = text_of(&output);
                let failed = has_failed(&output, &text);
                log.add(FROM, id, What::Result { text, failed, is_own: false });
            }
        }
        kind => log.report.ignored(&format!("response_item: {kind}")),
    }
}

fn event(p: &Value, log: &mut Log<'_>) {
    const FROM: From = From::Event;
    let id = p["call_id"].as_str().filter(|id| !id.is_empty());
    let shell = |input: &Value| What::Call { name: "shell".into(), input: input.clone() };
    match p["type"].as_str().unwrap_or_default() {
        "user_message" => log.say(FROM, Kind::User, None, vec![text_of(&p["message"])]),
        "agent_message" => log.say(FROM, Kind::Assistant, None, vec![text_of(&p["message"])]),
        "agent_reasoning" => log.say(FROM, Kind::Thinking, None, vec![text_of(&p["text"])]),
        "exec_command_begin" => log.add(FROM, id, shell(p)),
        "exec_command_end" => {
            if let Some(call) = id {
                // Some versions only write down the end.
                let is_own = !log.ends(call);
                if is_own {
                    log.add(FROM, id, shell(p));
                    log.ends(call);
                }
                let failed = p["exit_code"].as_i64().map(|c| c != 0);
                log.add(FROM, id, What::Result { text: text_of(&p["aggregated_output"]), failed, is_own });
            }
        }
        "patch_apply_end" => {
            let changes = if p["success"] == false { vec![] } else { changes_of("apply_patch", p) };
            if !changes.is_empty() || p["success"] == false {
                log.add(FROM, id, What::Changes(changes));
            }
        }
        "mcp_tool_call_end" => {
            let call = &p["invocation"];
            let name = format!("{}.{}", text_of(&call["server"]), text_of(&call["tool"]));
            log.add(FROM, id, What::Call { name, input: call["arguments"].clone() });
        }
        "item_completed" => item(&p["item"], log),
        kind => log.report.ignored(&format!("event_msg: {kind}")),
    }
}

fn item(item: &Value, log: &mut Log<'_>) {
    const FROM: From = From::Item;
    let id = item["id"].as_str();
    let call = |log: &mut Log<'_>, name: String, input: Value, text: String, failed: Option<bool>| {
        log.add(FROM, id, What::Call { name, input });
        if id.is_some_and(|id| !id.is_empty()) {
            log.add(FROM, id, What::Result { text, failed, is_own: true });
        }
    };
    match item["type"].as_str().unwrap_or_default() {
        "UserMessage" => log.say(FROM, Kind::User, id, vec![text_of(&item["content"])]),
        "AgentMessage" => log.say(FROM, Kind::Assistant, id, vec![text_of(&item["content"])]),
        "Reasoning" => log.say(FROM, Kind::Thinking, id, parts_of(&item["summary_text"])),
        "CommandExecution" => call(
            log,
            "shell".into(),
            item.clone(),
            text_of(&item["aggregated_output"]),
            item["exit_code"].as_i64().map(|c| c != 0),
        ),
        "McpToolCall" => call(
            log,
            format!("{}.{}", text_of(&item["server"]), text_of(&item["tool"])),
            item["arguments"].clone(),
            text_of(&item["result"]),
            item["result"]["isError"].as_bool(),
        ),
        "FileChange" => {
            let refused = item["status"] == "failed" || item["status"] == "declined";
            let changes = if refused { vec![] } else { changes_of("apply_patch", item) };
            if !changes.is_empty() || refused {
                log.add(FROM, id, What::Changes(changes));
            }
        }
        kind => log.report.ignored(&format!("item: {kind}")),
    }
}
