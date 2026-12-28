//! Small helpers shared by the store modules.

use crate::{Result, StoreError};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, Transaction, TransactionBehavior};
use std::time::{SystemTime, UNIX_EPOCH};
use wovra_protocol::{hex, sha256};

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| StoreError::Corrupt("the system random source failed".into()))?;
    Ok(bytes)
}

/// A fresh identifier with 128 random bits.
pub(crate) fn random_id(prefix: &str) -> Result<String> {
    Ok(format!("{prefix}{}", hex(&random::<16>()?)))
}

pub(crate) fn wall_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// The spelling the object store uses: 64 lowercase hex digits.
pub(crate) fn is_object_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// SHA-256 over length-prefixed parts under a domain name, so that no two lists of parts and no
/// two purposes can share a digest.
pub(crate) fn framed_digest(domain: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(64 + parts.iter().map(|p| p.len() + 8).sum::<usize>());
    for part in std::iter::once(&domain.as_bytes()).chain(parts) {
        buf.extend_from_slice(&(part.len() as u64).to_be_bytes());
        buf.extend_from_slice(part);
    }
    sha256(&buf)
}

/// A write transaction on a shared handle. Callers hold no other transaction on it.
pub(crate) fn immediate(conn: &Connection) -> Result<Transaction<'_>> {
    Ok(Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?)
}

/// RFC 8785 for the values the contracts allow: no fractions, integers within 2^53.
pub(crate) fn canonical_json(v: &serde_json::Value) -> Result<String> {
    fn write(v: &serde_json::Value, out: &mut String) -> Result<()> {
        use serde_json::Value;
        match v {
            Value::Number(n) => {
                const SAFE: u64 = (1 << 53) - 1;
                let safe = n.as_u64().is_some_and(|x| x <= SAFE)
                    || n.as_i64().is_some_and(|x| x.unsigned_abs() <= SAFE);
                if !safe {
                    return Err(StoreError::Corrupt(format!("number {n} has no canonical form here")));
                }
                out.push_str(&n.to_string());
            }
            Value::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(item, out)?;
                }
                out.push(']');
            }
            Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
                out.push('{');
                for (i, k) in keys.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(k)?);
                    out.push(':');
                    write(&map[k], out)?;
                }
                out.push('}');
            }
            other => out.push_str(&serde_json::to_string(other)?),
        }
        Ok(())
    }
    let mut out = String::new();
    write(v, &mut out)?;
    Ok(out)
}
