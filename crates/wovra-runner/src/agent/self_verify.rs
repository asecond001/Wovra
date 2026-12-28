//! Who may verify whose work (ADR-002 §1.6 #2). Two certificates on one machine are one
//! machine; what counts is the `host_id` Home gave it. The one exception is a grant from Home
//! for a workspace with a single Mac, and its results never count as independently verified.

use crate::{Result, RunnerError};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
};
use wovra_net::{VerificationJobKind, VerificationTrustLevel};

pub const ERR_SELF_VERIFY_FORBIDDEN: &str = "ERR_SELF_VERIFY_FORBIDDEN";

/// Home's permission to verify on the machine that also did the work. For one assignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfVerifyGrant {
    pub assignment_id: String,
    pub job_kind: VerificationJobKind,
    pub host_id: String,
    pub executor_workdir_nonce: String,
    /// Names the directory to verify in, which must never have existed.
    pub verifier_workdir_nonce: String,
    /// The Mac toolchain the task needs, as this runner advertises it.
    pub frozen_toolchain: String,
    pub policy_generation: u64,
    /// The machines of everybody who took part so far.
    pub upstream_host_ids: Vec<String>,
}

/// What a `verify_lease` says about machines. An older Home says nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct VerifyLeaseHosts {
    #[serde(default)]
    pub verifier_host_id: Option<String>,
    #[serde(default)]
    pub upstream_host_ids: Vec<String>,
    #[serde(default)]
    pub policy_generation: Option<u64>,
    #[serde(default)]
    pub input_trust: Option<VerificationTrustLevel>,
    #[serde(default)]
    pub self_verify_grant: Option<SelfVerifyGrant>,
}

/// The machine and the assignment a lease is checked against.
#[derive(Debug, Clone, Copy)]
pub struct VerifierSite<'a> {
    pub device_id: &'a str,
    /// From pairing. If unknown, what the lease says is used.
    pub host_id: Option<&'a str>,
    pub os: &'a str,
    pub toolchains: &'a [String],
    /// The newest policy generation this runner has seen.
    pub policy_generation: u64,
    pub assignment_id: &'a str,
    pub job_kind: VerificationJobKind,
    pub executor_device_id: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierVerdict {
    /// What a pass is worth. Never more than the inputs were.
    pub trust: VerificationTrustLevel,
    /// Set if this verifies the machine's own work.
    pub grant: Option<SelfVerifyGrant>,
}

/// Decides whether this runner may take the lease, before anything of it is started.
///
/// Without host ids the most that can be said is that it is another device. That is accepted
/// as before, but only counts as `SelfVerifiedSingleHost`, since it may be the same machine.
pub fn check_verifier(
    site: &VerifierSite<'_>,
    lease: &VerifyLeaseHosts,
) -> std::result::Result<VerifierVerdict, String> {
    use VerificationTrustLevel::{IndependentVerified, SelfVerifiedSingleHost};
    let refuse = |why: &str| Err(format!("{ERR_SELF_VERIFY_FORBIDDEN}: {why}"));

    let said = lease.verifier_host_id.as_deref();
    if site.host_id.is_some() && said.is_some() && site.host_id != said {
        return refuse("the lease names another host than this runner is bound to");
    }
    let host = site.host_id.or(said);
    if host == Some("") || lease.upstream_host_ids.iter().any(String::is_empty) {
        return refuse("a host id is empty");
    }
    let same_host = host.is_some_and(|h| lease.upstream_host_ids.iter().any(|u| u == h));
    if !same_host && site.executor_device_id != site.device_id {
        if lease.self_verify_grant.is_some() {
            return refuse("there is a grant, but this host took no part in the work");
        }
        let known = host.is_some() && !lease.upstream_host_ids.is_empty();
        let own = if known { IndependentVerified } else { SelfVerifiedSingleHost };
        let inputs = lease.input_trust.unwrap_or(SelfVerifiedSingleHost);
        return Ok(VerifierVerdict { trust: VerificationTrustLevel::combine(own, inputs), grant: None });
    }

    let Some(grant) = &lease.self_verify_grant else {
        return refuse("this host did the work itself and there is no grant");
    };
    let set = |ids: &[String]| ids.iter().cloned().collect::<BTreeSet<_>>();
    let checks = [
        (host == Some(grant.host_id.as_str()), "the grant is for another host"),
        (same_host, "the lease does not name this host as one that did the work"),
        (
            set(&grant.upstream_host_ids) == set(&lease.upstream_host_ids),
            "grant and lease name different upstream hosts",
        ),
        (
            !grant.assignment_id.is_empty() && grant.assignment_id == site.assignment_id,
            "the grant is for another assignment",
        ),
        (grant.job_kind == site.job_kind, "the grant is for another kind of job"),
        (
            is_nonce(&grant.executor_workdir_nonce) && is_nonce(&grant.verifier_workdir_nonce),
            "a workdir nonce is missing or malformed",
        ),
        (
            !grant.executor_workdir_nonce.eq_ignore_ascii_case(&grant.verifier_workdir_nonce),
            "executor and verifier have the same workdir nonce",
        ),
        (site.os == "macos", "only work that needs a Mac can be verified by the host that did it"),
        (
            !grant.frozen_toolchain.is_empty() && site.toolchains.contains(&grant.frozen_toolchain),
            "this runner does not have the frozen toolchain",
        ),
        (
            grant.policy_generation > 0
                && lease.policy_generation == Some(grant.policy_generation)
                && grant.policy_generation >= site.policy_generation,
            "the grant is from another policy generation",
        ),
    ];
    match checks.iter().find(|(ok, _)| !ok) {
        Some((_, why)) => refuse(why),
        None => Ok(VerifierVerdict { trust: SelfVerifiedSingleHost, grant: Some(grant.clone()) }),
    }
}

/// Safe as a file name, and long enough not to come up twice.
fn is_nonce(s: &str) -> bool {
    (16..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

/// The directory a self-verification runs in. Its content goes away with this value; an empty
/// marker stays, so that the same nonce is refused for good, also after a restart.
#[derive(Debug)]
pub struct FreshWorkdir(PathBuf);

impl FreshWorkdir {
    pub fn claim(runner_work_dir: &Path, grant: &SelfVerifyGrant) -> Result<Self> {
        let nonce = &grant.verifier_workdir_nonce;
        if !is_nonce(nonce) {
            return Err(RunnerError::Invalid(format!("{ERR_SELF_VERIFY_FORBIDDEN}: bad workdir nonce")));
        }
        let all = runner_work_dir.join("self-verify");
        fs::create_dir_all(&all)?;
        let marker = all.join(nonce);
        fs::create_dir(&marker).map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => RunnerError::Invalid(format!(
                "{ERR_SELF_VERIFY_FORBIDDEN}: workdir nonce {nonce:?} was used before"
            )),
            _ => RunnerError::Io(e),
        })?;
        let dir = marker.join("work");
        fs::create_dir(&dir)?;
        Ok(Self(fs::canonicalize(&dir)?))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for FreshWorkdir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use VerificationTrustLevel::{IndependentVerified, SelfVerifiedSingleHost};

    fn grant() -> SelfVerifyGrant {
        SelfVerifyGrant {
            assignment_id: "va-1".into(),
            job_kind: VerificationJobKind::NodeVerify,
            host_id: "h-1".into(),
            executor_workdir_nonce: "executor-nonce-0001".into(),
            verifier_workdir_nonce: "verifier-nonce-0001".into(),
            frozen_toolchain: "xcode-27.3".into(),
            policy_generation: 7,
            upstream_host_ids: vec!["h-1".into()],
        }
    }
    fn lease(grant: Option<SelfVerifyGrant>) -> VerifyLeaseHosts {
        VerifyLeaseHosts {
            verifier_host_id: Some("h-1".into()),
            upstream_host_ids: vec!["h-1".into()],
            policy_generation: Some(7),
            input_trust: Some(IndependentVerified),
            self_verify_grant: grant,
        }
    }
    fn check(
        change: impl Fn(&mut VerifierSite<'_>),
        lease: &VerifyLeaseHosts,
    ) -> std::result::Result<VerificationTrustLevel, String> {
        let toolchains = ["git".to_owned(), "xcode-27.3".to_owned()];
        let mut site = VerifierSite {
            device_id: "mac-cert-2",
            host_id: Some("h-1"),
            os: "macos",
            toolchains: &toolchains,
            policy_generation: 7,
            assignment_id: "va-1",
            job_kind: VerificationJobKind::NodeVerify,
            executor_device_id: "mac-cert-1",
        };
        change(&mut site);
        check_verifier(&site, lease).map(|v| {
            assert_eq!(v.grant, lease.self_verify_grant);
            v.trust
        })
    }

    #[test]
    fn a_second_certificate_does_not_make_a_second_host() {
        assert!(check(|_| {}, &lease(None)).unwrap_err().contains("no grant"));
        // Also if only Home or only the runner knows the host.
        assert!(check(|s| s.host_id = None, &lease(None)).is_err());
        assert!(check(|_| {}, &VerifyLeaseHosts { verifier_host_id: None, ..lease(None) }).is_err());
        // One of several upstream hosts is enough.
        let mut many = lease(None);
        many.upstream_host_ids.insert(0, "h-0".into());
        assert!(check(|_| {}, &many).is_err());
        // The same certificate, without any host ids.
        assert!(check(|s| s.executor_device_id = "mac-cert-2", &VerifyLeaseHosts::default()).is_err());
    }

    #[test]
    fn a_valid_grant_gives_the_lower_trust_only() {
        let ok = lease(Some(grant()));
        assert_eq!(check(|_| {}, &ok), Ok(SelfVerifiedSingleHost));
        assert_eq!(check(|s| s.executor_device_id = "mac-cert-2", &ok), Ok(SelfVerifiedSingleHost));
    }

    #[test]
    fn every_field_of_the_grant_counts() {
        type Change = fn(&mut SelfVerifyGrant);
        let cases: [(&str, Change); 12] = [
            ("assignment", |g| g.assignment_id = "va-2".into()),
            ("kind of job", |g| g.job_kind = VerificationJobKind::BuildCandidate),
            ("another host", |g| g.host_id = "h-2".into()),
            ("same workdir nonce", |g| g.verifier_workdir_nonce = g.executor_workdir_nonce.clone()),
            ("same workdir nonce", |g| {
                g.verifier_workdir_nonce = g.executor_workdir_nonce.to_ascii_uppercase()
            }),
            ("malformed", |g| g.executor_workdir_nonce.clear()),
            ("malformed", |g| g.verifier_workdir_nonce = "../../../elsewhere/x".into()),
            ("toolchain", |g| g.frozen_toolchain = "xcode-26.0".into()),
            ("toolchain", |g| g.frozen_toolchain.clear()),
            ("policy generation", |g| g.policy_generation = 6),
            ("upstream hosts", |g| g.upstream_host_ids.clear()),
            ("upstream hosts", |g| g.upstream_host_ids.push("h-9".into())),
        ];
        for (want, change) in cases {
            let mut g = grant();
            change(&mut g);
            let e = check(|_| {}, &lease(Some(g))).unwrap_err();
            assert!(e.contains(want) && e.contains(ERR_SELF_VERIFY_FORBIDDEN), "{want}: {e}");
        }
        let ok = lease(Some(grant()));
        assert!(check(|s| s.policy_generation = 8, &ok).unwrap_err().contains("policy generation"));
        assert!(check(|s| s.os = "linux", &ok).unwrap_err().contains("Mac"));
        assert!(check(|s| s.host_id = Some("h-2"), &ok).unwrap_err().contains("bound to"));
        let unnamed = VerifyLeaseHosts { upstream_host_ids: vec![], ..ok };
        assert!(check(|s| s.executor_device_id = "mac-cert-2", &unnamed).is_err());
    }

    #[test]
    fn independence_needs_proof_and_trust_never_rises() {
        let other = |l: VerifyLeaseHosts| VerifyLeaseHosts { upstream_host_ids: vec!["h-2".into()], ..l };
        assert_eq!(check(|_| {}, &other(lease(None))), Ok(IndependentVerified));
        for input_trust in [Some(SelfVerifiedSingleHost), None] {
            let l = VerifyLeaseHosts { input_trust, ..other(lease(None)) };
            assert_eq!(check(|_| {}, &l), Ok(SelfVerifiedSingleHost));
        }
        assert!(check(|_| {}, &other(lease(Some(grant())))).unwrap_err().contains("took no part"));
        // From an older Home.
        assert_eq!(check(|_| {}, &VerifyLeaseHosts::default()), Ok(SelfVerifiedSingleHost));
    }

    #[test]
    fn a_nonce_is_good_for_one_directory() {
        let dir = tempfile::tempdir().unwrap();
        let first = FreshWorkdir::claim(dir.path(), &grant()).unwrap();
        fs::write(first.path().join("left-over"), "x").unwrap();
        assert!(FreshWorkdir::claim(dir.path(), &grant()).is_err());
        let path = first.path().to_owned();
        drop(first);
        assert!(!path.exists());
        let again = FreshWorkdir::claim(dir.path(), &grant()).unwrap_err().to_string();
        assert!(again.contains("used before"), "{again}");
        let escape = SelfVerifyGrant { verifier_workdir_nonce: "../../escape-escape".into(), ..grant() };
        assert!(FreshWorkdir::claim(dir.path(), &escape).is_err());
    }
}
