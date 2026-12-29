//! Takes credentials out of everything that is handed to another engine or kept with it.

use serde_json::Value;
use wovra_m1::codex::redact;
use wovra_proxy::redact_secrets;

/// `text` without anything that looks like a credential.
pub fn scrub(text: &str) -> String {
    url_userinfo(redact_secrets(&redact(text, &[]), &[]))
}

/// `https://user:password@host` keeps the host only.
fn url_userinfo(text: String) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(at) = rest.find("://") {
        let (before, after) = rest.split_at(at + 3);
        out.push_str(before);
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | '<' | '>'))
            .unwrap_or(after.len());
        if let Some(user) = after[..end].rfind('@') {
            out.push_str("[redacted]");
            rest = &after[user..];
        } else {
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Applies [`scrub`] to every string in `value`, also to those in fields added later. Only
/// `keep` lists fields that are names of our own and have to stay as they are.
pub fn scrub_value(value: &mut Value, keep: &[&str]) {
    match value {
        Value::String(s) => *s = scrub(s),
        Value::Array(a) => a.iter_mut().for_each(|v| scrub_value(v, keep)),
        Value::Object(o) => {
            for (k, v) in o.iter_mut() {
                if !(keep.contains(&k.as_str()) && v.is_string()) {
                    scrub_value(v, keep);
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_go_and_the_rest_stays() {
        for (text, gone, kept) in [
            ("push to https://bob:hunter2pw@git.example/x now", "hunter2pw", "@git.example/x now"),
            ("feature/sk-ant-api03-0123456789abcdef", "0123456789abcdef", "feature/"),
            ("token=ghp_0123456789abcdefghij end", "0123456789abcdefghij", " end"),
            ("src/AKIA0123456789ABCDEF.txt", "0123456789ABCDEF", "src/"),
        ] {
            let s = scrub(text);
            assert!(!s.contains(gone) && s.contains(kept), "{s}");
        }
        assert_eq!(
            scrub("see https://a.example/b?c=1 and mail@x.org"),
            "see https://a.example/b?c=1 and mail@x.org"
        );
    }
}
