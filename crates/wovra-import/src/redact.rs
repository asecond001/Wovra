//! Takes credentials out of everything that is imported, and counts them.
//!
//! Rules for what old logs contain come first (tokens by their shape, values by their name, keys
//! in PEM format and pieces of them), then those every engine's output goes through.

use regex::{Captures, Regex};
use serde_json::Value;
use std::sync::LazyLock;

const GONE: &str = "[redacted]";

/// Names whose value is a credential, whatever it looks like. Also `refreshToken` or `DB_PASSWORD`.
const NAME: &str = r"(?:api[_-]?key|access[_-]?key(?:[_-]?id)?|secret(?:[_-]?(?:access[_-]?)?key)?|token|password|passwd|passphrase|private[_-]?key|client[_-]?secret|credentials?)";

/// A rule and what replaces a match: `$1` and `$2` stay.
type Rule = (Regex, &'static str);

fn rule(pattern: &str, with: &'static str) -> Rule {
    (Regex::new(pattern).expect("a fixed pattern"), with)
}

static SHAPES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    vec![
        // A whole key, one whose end is missing, and one whose beginning is.
        rule(
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\z)",
            GONE,
        ),
        rule(r"(?:[A-Za-z0-9+/=]|\\[nr]|\s){24,}-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----", GONE),
        rule(r"(?:[A-Za-z0-9+/]{64}(?:\r?\n|\\n)){2,}[A-Za-z0-9+/=]*", GONE),
        rule(r"\bsk-[A-Za-z0-9_-]{12,}", GONE),
        rule(
            r"\b(?:gh[opsru]|github_pat|glpat|npm|hf|pypi|dop_v1|shpat|lin_api|wovra_att|[sr]k_live|[sr]k_test|whsec)[_-][A-Za-z0-9_-]{12,}",
            GONE,
        ),
        rule(r"\bxox[a-z]-[A-Za-z0-9-]{10,}|\bxapp-[A-Za-z0-9-]{10,}", GONE),
        rule(r"\b(?:AKIA|ASIA)[A-Z0-9]{12,}", GONE),
        rule(
            r"\bAIza[A-Za-z0-9_-]{20,}|\bya29\.[A-Za-z0-9_.-]{12,}|\bGOCSPX-[A-Za-z0-9_-]{12,}|\b1//0[A-Za-z0-9_-]{20,}",
            GONE,
        ),
        rule(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}", GONE),
        rule(r"\beyJ[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]*){0,4}", GONE),
        // `https://user:password@host`
        rule(r#"(://)[^\s/?#"'<>@]+@"#, "$1[redacted]@"),
    ]
});

static CONTEXT: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    vec![
        rule(
            r#"(?i)(\b(?:proxy-)?authorization["'\\]*\s*[:=]\s*["'\\]*)(?:(?:basic|bearer|token|digest)\s+)?[^\s"'\\\[][^\s"'\\]{5,}"#,
            "$1[redacted]",
        ),
        rule(r#"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{8,}"#, "$1[redacted]"),
        rule(r#"(?i)(\b(?:set-)?cookie["'\\]*\s*:\s*["'\\]*)[^\s"'\\\[][^\r\n"'\\]{7,}"#, "$1[redacted]"),
        // The quotes may be escaped, as they are for JSON inside JSON.
        rule(&format!(r#"(?i)({NAME}\\*["']?\s*[:=]\s*\\*")[^"\\\[][^"\\]{{3,}}"#), "$1[redacted]"),
        rule(&format!(r"(?i)({NAME}\\*[\x22']?\s*[:=]\s*\\*')[^'\\\[][^'\\]{{3,}}"), "$1[redacted]"),
        rule(
            &format!(
                r#"(?i)({NAME}\\*["']?\s*[:=]\s*)[^\s"'\\,;&(){{}}\[\]<$][^\s"'\\,;&(){{}}\[\]<]{{5,}}"#
            ),
            "$1[redacted]",
        ),
        rule(&format!(r"(?i)(--?{NAME}\s+)[^\s\x22'\\\[$-][^\s\x22'\\]{{5,}}"), "$1[redacted]"),
    ]
});

static SECRET_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"(?i)(?:{NAME}|authorization|cookie)$")).expect("a fixed pattern"));

fn apply(rules: &[Rule], text: &str) -> String {
    let mut out = text.to_owned();
    for (pattern, with) in rules {
        if pattern.is_match(&out) {
            let replace = |c: &Captures<'_>| {
                let mut s = String::new();
                c.expand(with, &mut s);
                s
            };
            out = pattern.replace_all(&out, replace).into_owned();
        }
    }
    out
}

fn marks(text: &str) -> usize {
    text.matches("[redacted").count() + text.matches("[REDACTED").count()
}

/// `text` without anything that looks like a credential, and how many there were.
pub fn scrub(text: &str) -> (String, u64) {
    let out = apply(&CONTEXT, &apply(&SHAPES, text));
    let out = wovra_proxy::redact_secrets(&wovra_m1::codex::redact(&out, &[]), &[]);
    let found = marks(&out).saturating_sub(marks(text)) as u64;
    (out, found)
}

/// The same for a path, by all the same rules. Only the home directory it begins with stays, so
/// that it still says where something is.
pub fn scrub_path(path: &str) -> (String, u64) {
    let homes = ["HOME", "USERPROFILE"].iter().filter_map(|v| std::env::var(v).ok());
    let home = homes.filter(|h| h.len() > 1).find(|h| {
        path.strip_prefix(h.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '\\']))
    });
    let (home, rest) = path.split_at(home.map_or(0, |h| h.len()));
    let (rest, found) = scrub(rest);
    (format!("{home}{rest}"), found)
}

/// Every string in something that is about to be shown, names of fields aside.
pub fn scrub_shown(v: &mut Value) {
    match v {
        Value::String(s) => *s = scrub_path(s).0,
        Value::Array(a) => a.iter_mut().for_each(scrub_shown),
        Value::Object(o) => o.values_mut().for_each(scrub_shown),
        _ => {}
    }
}

/// Replaces values in `v` that are credentials by their name alone.
pub fn scrub_named(v: &mut Value) -> u64 {
    match v {
        Value::Array(a) => a.iter_mut().map(scrub_named).sum(),
        Value::Object(o) => o
            .iter_mut()
            .map(|(k, v)| match v {
                Value::String(s) if !s.is_empty() && SECRET_NAME.is_match(k) => {
                    *s = GONE.into();
                    1
                }
                v => scrub_named(v),
            })
            .sum(),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_kind_of_credential_goes() {
        let line = "q83vEjRWeJASNFZ4kBI0VniQEjRWeJASNFZ4kBI0VniQEjRWeJASNFZ4kBI0Vni0";
        let pem =
            format!("-----BEGIN RSA PRIVATE KEY-----\n{line}\n{line}\nq83v\n-----END RSA PRIVATE KEY-----");
        for (text, gone, kept) in [
            ("use sk-ant-api03-SECRETSECRETSECRET now".to_owned(), "SECRETSECRET", " now"),
            ("Authorization: Bearer SECRET.SECRET-1 next".into(), "SECRET", " next"),
            ("authorization: Basic U0VDUkVUOnB3 next".into(), "U0VDUkVU", " next"),
            (r#"{"refresh_token":"SECRET-r1","x":1}"#.into(), "SECRET", r#""x":1"#),
            (r#"{\"refreshToken\": \"SECRET-r2\", \"x\":1}"#.into(), "SECRET", "x"),
            ("password = 'SECRET with spaces' ok".into(), "SECRET", " ok"),
            ("export DB_PASSWORD=SECRETpw1\nls".into(), "SECRET", "\nls"),
            ("curl 'https://x.example/?access_token=SECRET123&a=b'".into(), "SECRET", "=b"),
            ("git clone https://me:SECRETpw@git.example/r".into(), "SECRET", "git.example/r"),
            ("tool --api-key SECRETkey1 run".into(), "SECRET", " run"),
            ("Cookie: sid=SECRETcookie; b=2".into(), "SECRET", "Cookie"),
            ("ya29.SECRETSECRETSECRET end".into(), "SECRET", " end"),
            ("AIzaSECRETSECRETSECRETSECRET1 end".into(), "SECRET", " end"),
            ("eyJhbGciOiJSUzI1NiJ9.eyJTRUNSRVQi.c2lnbg end".into(), "eyJTRUN", " end"),
            (format!("a {pem} b"), "q83v", " b"),
            // Pieces of a key, as they are left when a log cuts it.
            (format!("a -----BEGIN PRIVATE KEY-----\n{line}"), "q83v", "a "),
            (format!("{line}\n{line}\n-----END PRIVATE KEY----- b"), "q83v", " b"),
            (format!("x\n{line}\n{line}\nq83v"), "q83v", "x"),
            (pem.replace('\n', "\\n"), "q83v", ""),
        ] {
            let (out, n) = scrub(&text);
            assert!(!out.contains(gone) && out.contains(kept) && n > 0, "{text}\n-> {out} ({n})");
            // Doing it again changes nothing and finds nothing.
            assert_eq!(scrub(&out), (out.clone(), 0), "{text}");
        }
    }

    #[test]
    fn ordinary_text_stays() {
        for text in [
            "Fix the tokenizer: max_tokens = 4096, see https://a.example/b?c=1 or mail@x.org",
            "basic understanding of bearer bonds",
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08  file",
            "密码登录页面需要重做",
        ] {
            assert_eq!(scrub(text), (text.to_owned(), 0));
        }
        assert_eq!(scrub_path("/srv/my secret project/tokens"), ("/srv/my secret project/tokens".into(), 0));
    }

    #[test]
    fn paths_go_through_the_same_rules_and_keep_their_home() {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/nowhere".into());
        for path in
            ["/srv/password=SECRETpw1/app", "/srv/Bearer SECRETSECRET1/x", "/srv/sk-ant-SECRETSECRETSECRET"]
        {
            for path in [path.to_owned(), format!("{home}{path}")] {
                let (out, n) = scrub_path(&path);
                assert!(!out.contains("SECRET") && n > 0, "{out}");
                assert_eq!(out.starts_with(&home), path.starts_with(&home));
                assert_eq!(scrub_path(&out), (out.clone(), 0));
            }
        }
        assert_eq!(scrub_path(&home).0, home);
    }

    #[test]
    fn values_go_by_the_name_of_their_field() {
        let mut v = json!({ "env": [{ "clientSecret": "x1", "n": 1 }], "path": "a", "token": "abc" });
        assert_eq!(scrub_named(&mut v), 2);
        assert_eq!(v, json!({ "env": [{ "clientSecret": GONE, "n": 1 }], "path": "a", "token": GONE }));
    }
}
