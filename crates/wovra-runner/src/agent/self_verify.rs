//! Who may verify whose work (ADR-002 §1.6 #2, P0 #1 & P0 #2).
//!
//! Two certificates on one machine are one machine; what counts is the `host_id` Home bound to
//! each device. Missing `host_id` bindings (on either the verifier or ANY upstream executor)
//! MUST be refused fail-closed — NEVER treated as `Ok(SelfVerifiedSingleHost, grant=None)`.
//!
//! The one exception to independent-host verification is an explicit [`SelfVerifyGrant`] from
//! Home for a workspace with a single Mac, validated field-by-field AND confirmed by a fresh
//! [`VerificationJobClaimAck`] before execution inside a claimed isolated workspace tagged with
//! `verifier_workdir_nonce`.

use crate::{Result, RunnerError};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
};
use wovra_net::{VerificationJobKind, VerificationTrustLevel};

pub const ERR_SELF_VERIFY_FORBIDDEN: &str = "ERR_SELF_VERIFY_FORBIDDEN";

/// Home's permission to verify on the machine that also did the work (ADR-002 §1.6 #2).
/// Bound to a single assignment, grant id, verifier device, host, binding generation,
/// trusted toolchain digest, policy generation, upstream hosts, and distinct workdir nonces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfVerifyGrant {
    pub grant_id: String,
    pub assignment_id: String,
    pub job_kind: VerificationJobKind,
    pub verifier_device_id: String,
    pub host_id: String,
    pub binding_generation: u64,
    pub trusted_toolchain_digest: String,
    pub policy_generation: u64,
    /// The machines of everybody who took part so far.
    pub upstream_host_ids: Vec<String>,
    /// Execution workdir nonces of upstream attempts; every one MUST differ from `verifier_workdir_nonce`.
    pub upstream_execution_nonces: Vec<String>,
    /// Names the directory to verify in, which must never have existed.
    pub verifier_workdir_nonce: String,
}

/// Runner -> Home pre-execution claim frame for v2 `NodeVerify` / U4 self-verify.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationJobClaim {
    pub assignment_id: String,
    pub job_kind: VerificationJobKind,
    pub verifier_device_id: String,
    pub verifier_host_id: String,
    pub binding_generation: u64,
    pub policy_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_toolchain_digest: Option<String>,
    pub upstream_execution_nonces: Vec<String>,
    pub verifier_workdir_nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
}

/// Home -> Runner pre-execution confirmation required before running v2 `NodeVerify` / U4 self-verify.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationJobClaimAck {
    pub assignment_id: String,
    pub job_kind: VerificationJobKind,
    pub verifier_device_id: String,
    pub verifier_host_id: String,
    pub binding_generation: u64,
    pub policy_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_toolchain_digest: Option<String>,
    pub upstream_execution_nonces: Vec<String>,
    pub verifier_workdir_nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    pub approved: bool,
    #[serde(default)]
    pub reason: String,
}

/// What a verification lease says about machines, trust, nonces, grant, and claim ACK.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct VerifyLeaseHosts {
    #[serde(default)]
    pub schema_version: Option<u32>,
    #[serde(default)]
    pub verifier_host_id: Option<String>,
    #[serde(default)]
    pub binding_generation: Option<u64>,
    #[serde(default)]
    pub upstream_host_ids: Vec<String>,
    /// Upstream execution devices that lacked a `host_id` binding at dispatch time.
    #[serde(default)]
    pub unbound_upstream_devices: Vec<String>,
    #[serde(default)]
    pub upstream_execution_nonces: Vec<String>,
    #[serde(default)]
    pub verifier_workdir_nonce: Option<String>,
    #[serde(default)]
    pub policy_generation: Option<u64>,
    #[serde(default)]
    pub input_trust: Option<VerificationTrustLevel>,
    #[serde(default)]
    pub self_verify_grant: Option<SelfVerifyGrant>,
    /// Inline `claim_ack` on a lease is FORBIDDEN (Round-2 P0 #2); present only so we actively
    /// reject any lease attempting to smuggle an unverified inline ACK instead of completing the
    /// `verification_job_claim` -> `verification_job_claim_ack` handshake!
    #[serde(default)]
    pub claim_ack: Option<serde_json::Value>,
}

impl VerifyLeaseHosts {
    pub fn has_v2_or_host_fields(&self) -> bool {
        *self != Self::default()
    }

    pub fn requires_claim_ack(&self, verdict: &VerifierVerdict) -> bool {
        self.schema_version == Some(2)
            || verdict.grant.is_some()
            || self.verifier_workdir_nonce.is_some()
            || self.claim_ack.is_some()
    }
}

/// The machine and assignment a verification lease is checked against.
#[derive(Debug, Clone, Copy)]
pub struct VerifierSite<'a> {
    pub device_id: &'a str,
    /// From Home host binding. Missing `host_id` on both site and lease is ALWAYS refused.
    pub host_id: Option<&'a str>,
    /// Current host-binding generation for this runner.
    pub binding_generation: u64,
    pub os: &'a str,
    /// Trusted toolchain digests registered on this Mac runner.
    pub trusted_toolchain_digests: &'a [String],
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
    /// Set if this verifies the machine's own work under an explicit U4 grant.
    pub grant: Option<SelfVerifyGrant>,
    /// Bound `host_id` of the verifier.
    pub verifier_host_id: String,
    /// Claimed workdir nonce when required by v2 / U4 self-verify.
    pub verifier_workdir_nonce: Option<String>,
    /// Echoed upstream execution nonces.
    pub upstream_execution_nonces: Vec<String>,
}

/// Decides whether this runner may take the lease, before anything of it is started.
///
/// Strictly fails closed (`Err`) whenever verifier `host_id` or ANY upstream `host_id` binding
/// is missing — NEVER returns `Ok(SelfVerifiedSingleHost, grant=None)` for unbound devices!
pub fn validate_verification_trust(
    site: &VerifierSite<'_>,
    lease: &VerifyLeaseHosts,
) -> std::result::Result<VerifierVerdict, String> {
    use VerificationTrustLevel::{IndependentVerified, SelfVerifiedSingleHost};
    let refuse = |why: &str| Err(format!("{ERR_SELF_VERIFY_FORBIDDEN}: {why}"));

    if lease.claim_ack.is_some() {
        return refuse(
            "inline claim_ack on lease is forbidden; a matched pending claim handshake is required",
        );
    }

    let said = lease.verifier_host_id.as_deref();
    if site.host_id.is_some() && said.is_some() && site.host_id != said {
        return refuse("the lease names another host than this runner is bound to");
    }
    let Some(host) = site.host_id.or(said).filter(|h| !h.trim().is_empty()) else {
        return refuse("host_unbound: verifier host_id binding is missing");
    };
    if !lease.unbound_upstream_devices.is_empty() {
        return refuse("host_unbound: one or more upstream execution devices lack a host_id binding");
    }
    if lease.upstream_host_ids.is_empty() || lease.upstream_host_ids.iter().any(|u| u.trim().is_empty()) {
        return refuse("host_unbound: upstream host_id bindings are missing or empty");
    }
    if site.binding_generation > 0 && lease.binding_generation.is_some_and(|bg| bg < site.binding_generation)
    {
        return refuse("the lease carries a stale binding_generation");
    }

    let same_host = lease.upstream_host_ids.iter().any(|u| u == host);
    if !same_host && site.executor_device_id != site.device_id {
        if lease.self_verify_grant.is_some() {
            return refuse("there is a grant, but this host took no part in the work");
        }
        if let Some(ref vn) = lease.verifier_workdir_nonce {
            if !is_nonce(vn) {
                return refuse("verifier_workdir_nonce is malformed");
            }
            if lease.upstream_execution_nonces.iter().any(|en| !is_nonce(en) || en.eq_ignore_ascii_case(vn)) {
                return refuse(
                    "upstream execution nonce is malformed or collides with verifier_workdir_nonce",
                );
            }
        }
        let inputs = lease.input_trust.unwrap_or(SelfVerifiedSingleHost);
        return Ok(VerifierVerdict {
            trust: VerificationTrustLevel::combine(IndependentVerified, inputs),
            grant: None,
            verifier_host_id: host.to_owned(),
            verifier_workdir_nonce: lease.verifier_workdir_nonce.clone(),
            upstream_execution_nonces: lease.upstream_execution_nonces.clone(),
        });
    }

    let Some(grant) = &lease.self_verify_grant else {
        return refuse("this host did the work itself and there is no grant");
    };
    let set = |ids: &[String]| ids.iter().cloned().collect::<BTreeSet<_>>();
    let all_nonces_valid_and_distinct = is_nonce(&grant.verifier_workdir_nonce)
        && !grant.upstream_execution_nonces.is_empty()
        && grant
            .upstream_execution_nonces
            .iter()
            .all(|n| is_nonce(n) && !n.eq_ignore_ascii_case(&grant.verifier_workdir_nonce));
    let lease_nonce_matches =
        lease.verifier_workdir_nonce.as_deref().is_none_or(|n| n == grant.verifier_workdir_nonce);
    let lease_upstream_nonces_match = lease.upstream_execution_nonces.is_empty()
        || set(&lease.upstream_execution_nonces) == set(&grant.upstream_execution_nonces);

    let checks = [
        (!grant.grant_id.trim().is_empty(), "grant_id is empty"),
        (
            !grant.assignment_id.is_empty() && grant.assignment_id == site.assignment_id,
            "the grant is for another assignment",
        ),
        (grant.job_kind == site.job_kind, "the grant is for another kind of job"),
        (
            !grant.verifier_device_id.is_empty() && grant.verifier_device_id == site.device_id,
            "the grant is for another verifier_device_id",
        ),
        (host == grant.host_id.as_str(), "the grant is for another host"),
        (same_host, "the lease does not name this host as one that did the work"),
        (
            grant.binding_generation > 0
                && lease.binding_generation == Some(grant.binding_generation)
                && grant.binding_generation >= site.binding_generation,
            "the grant is from another binding_generation",
        ),
        (
            !grant.trusted_toolchain_digest.trim().is_empty()
                && site.trusted_toolchain_digests.contains(&grant.trusted_toolchain_digest),
            "this runner does not have the frozen trusted_toolchain_digest",
        ),
        (
            grant.policy_generation > 0
                && lease.policy_generation == Some(grant.policy_generation)
                && grant.policy_generation >= site.policy_generation,
            "the grant is from another policy generation",
        ),
        (
            set(&grant.upstream_host_ids) == set(&lease.upstream_host_ids),
            "grant and lease name different upstream hosts",
        ),
        (
            all_nonces_valid_and_distinct,
            "upstream_execution_nonces or verifier_workdir_nonce is missing, malformed, or collides",
        ),
        (lease_nonce_matches, "lease verifier_workdir_nonce does not match grant"),
        (lease_upstream_nonces_match, "lease upstream_execution_nonces do not match grant"),
        (site.os == "macos", "only work that needs a Mac can be verified by the host that did it"),
    ];
    match checks.iter().find(|(ok, _)| !ok) {
        Some((_, why)) => refuse(why),
        None => Ok(VerifierVerdict {
            trust: SelfVerifiedSingleHost,
            grant: Some(grant.clone()),
            verifier_host_id: host.to_owned(),
            verifier_workdir_nonce: Some(grant.verifier_workdir_nonce.clone()),
            upstream_execution_nonces: grant.upstream_execution_nonces.clone(),
        }),
    }
}

/// Backward-compatible alias for [`validate_verification_trust`].
pub fn check_verifier(
    site: &VerifierSite<'_>,
    lease: &VerifyLeaseHosts,
) -> std::result::Result<VerifierVerdict, String> {
    validate_verification_trust(site, lease)
}

/// Builds the pre-execution [`VerificationJobClaim`] that the runner submits to Home and waits
/// to see confirmed in [`VerificationJobClaimAck`] before executing v2 `NodeVerify` / U4 self-verify.
pub fn build_verification_claim(
    site: &VerifierSite<'_>,
    lease: &VerifyLeaseHosts,
    verdict: &VerifierVerdict,
) -> std::result::Result<VerificationJobClaim, String> {
    let refuse = |why: &str| Err(format!("{ERR_SELF_VERIFY_FORBIDDEN}: {why}"));
    let verifier_workdir_nonce = verdict
        .verifier_workdir_nonce
        .clone()
        .ok_or_else(|| format!("{ERR_SELF_VERIFY_FORBIDDEN}: missing verifier_workdir_nonce for claim"))?;
    if !is_nonce(&verifier_workdir_nonce) {
        return refuse("verifier_workdir_nonce is malformed");
    }
    let (binding_generation, policy_generation, trusted_toolchain_digest, grant_id) =
        if let Some(g) = &verdict.grant {
            (
                g.binding_generation,
                g.policy_generation,
                Some(g.trusted_toolchain_digest.clone()),
                Some(g.grant_id.clone()),
            )
        } else {
            let bg = lease.binding_generation.unwrap_or(site.binding_generation);
            let pg = lease.policy_generation.unwrap_or(site.policy_generation);
            if bg == 0 || pg == 0 {
                return refuse("binding_generation and policy_generation must be > 0 for v2 claim");
            }
            (bg, pg, None, None)
        };
    Ok(VerificationJobClaim {
        assignment_id: site.assignment_id.to_owned(),
        job_kind: site.job_kind,
        verifier_device_id: site.device_id.to_owned(),
        verifier_host_id: verdict.verifier_host_id.clone(),
        binding_generation,
        policy_generation,
        trusted_toolchain_digest,
        upstream_execution_nonces: verdict.upstream_execution_nonces.clone(),
        verifier_workdir_nonce,
        grant_id,
    })
}

/// Validates that Home's [`VerificationJobClaimAck`] matches the exact pending
/// [`VerificationJobClaim`] previously emitted by this runner, in addition to site/lease/verdict
/// checks (Round-2 P0 #2).
pub fn validate_claim_ack_for_pending(
    site: &VerifierSite<'_>,
    lease: &VerifyLeaseHosts,
    verdict: &VerifierVerdict,
    pending_claim: &VerificationJobClaim,
    ack: &VerificationJobClaimAck,
) -> std::result::Result<(), String> {
    let refuse = |why: &str| Err(format!("{ERR_SELF_VERIFY_FORBIDDEN}: claim_ack rejected: {why}"));
    let set = |ids: &[String]| ids.iter().cloned().collect::<BTreeSet<_>>();
    let matches_pending = [
        (ack.assignment_id == pending_claim.assignment_id, "pending assignment_id mismatch"),
        (ack.job_kind == pending_claim.job_kind, "pending job_kind mismatch"),
        (ack.verifier_device_id == pending_claim.verifier_device_id, "pending verifier_device_id mismatch"),
        (ack.verifier_host_id == pending_claim.verifier_host_id, "pending verifier_host_id mismatch"),
        (ack.binding_generation == pending_claim.binding_generation, "pending binding_generation mismatch"),
        (ack.policy_generation == pending_claim.policy_generation, "pending policy_generation mismatch"),
        (
            ack.trusted_toolchain_digest == pending_claim.trusted_toolchain_digest,
            "pending trusted_toolchain_digest mismatch",
        ),
        (
            ack.verifier_workdir_nonce == pending_claim.verifier_workdir_nonce,
            "pending verifier_workdir_nonce mismatch",
        ),
        (
            set(&ack.upstream_execution_nonces) == set(&pending_claim.upstream_execution_nonces),
            "pending upstream_execution_nonces mismatch",
        ),
        (ack.grant_id == pending_claim.grant_id, "pending grant_id mismatch"),
    ];
    if let Some((_, why)) = matches_pending.iter().find(|(ok, _)| !ok) {
        return refuse(why);
    }
    validate_claim_ack(site, lease, verdict, ack)
}

/// Validates Home's [`VerificationJobClaimAck`] strictly against the site, lease, and verdict
/// BEFORE the verifier claims the workdir or launches any command (P0 #2).
pub fn validate_claim_ack(
    site: &VerifierSite<'_>,
    lease: &VerifyLeaseHosts,
    verdict: &VerifierVerdict,
    ack: &VerificationJobClaimAck,
) -> std::result::Result<(), String> {
    let refuse = |why: &str| Err(format!("{ERR_SELF_VERIFY_FORBIDDEN}: claim_ack rejected: {why}"));
    if !ack.approved {
        let detail = if ack.reason.is_empty() { "not approved by Home" } else { ack.reason.as_str() };
        return refuse(detail);
    }
    let set = |ids: &[String]| ids.iter().cloned().collect::<BTreeSet<_>>();
    let nonces_ok = is_nonce(&ack.verifier_workdir_nonce)
        && ack
            .upstream_execution_nonces
            .iter()
            .all(|n| is_nonce(n) && !n.eq_ignore_ascii_case(&ack.verifier_workdir_nonce));
    let common_checks = [
        (ack.assignment_id == site.assignment_id, "assignment_id mismatch"),
        (ack.job_kind == site.job_kind, "job_kind mismatch"),
        (ack.verifier_device_id == site.device_id, "verifier_device_id mismatch"),
        (ack.verifier_host_id == verdict.verifier_host_id, "verifier_host_id mismatch"),
        (
            ack.binding_generation > 0
                && ack.binding_generation >= site.binding_generation
                && lease.binding_generation.is_none_or(|bg| bg == ack.binding_generation),
            "binding_generation mismatch",
        ),
        (
            ack.policy_generation > 0
                && ack.policy_generation >= site.policy_generation
                && lease.policy_generation.is_none_or(|pg| pg == ack.policy_generation),
            "policy_generation mismatch",
        ),
        (nonces_ok, "nonces missing, malformed, or colliding"),
    ];
    if let Some((_, why)) = common_checks.iter().find(|(ok, _)| !ok) {
        return refuse(why);
    }
    if let Some(grant) = &verdict.grant {
        let grant_checks = [
            (ack.grant_id.as_deref() == Some(grant.grant_id.as_str()), "grant_id mismatch"),
            (ack.binding_generation == grant.binding_generation, "grant binding_generation mismatch"),
            (ack.policy_generation == grant.policy_generation, "grant policy_generation mismatch"),
            (
                ack.trusted_toolchain_digest.as_deref() == Some(grant.trusted_toolchain_digest.as_str()),
                "trusted_toolchain_digest mismatch",
            ),
            (ack.verifier_workdir_nonce == grant.verifier_workdir_nonce, "verifier_workdir_nonce mismatch"),
            (
                set(&ack.upstream_execution_nonces) == set(&grant.upstream_execution_nonces),
                "upstream_execution_nonces mismatch",
            ),
        ];
        if let Some((_, why)) = grant_checks.iter().find(|(ok, _)| !ok) {
            return refuse(why);
        }
    } else {
        if ack.grant_id.is_some() {
            return refuse("unexpected grant_id on independent verification claim_ack");
        }
        if let Some(ref want_nonce) = verdict.verifier_workdir_nonce
            && &ack.verifier_workdir_nonce != want_nonce
        {
            return refuse("verifier_workdir_nonce mismatch");
        }
        if !verdict.upstream_execution_nonces.is_empty()
            && set(&ack.upstream_execution_nonces) != set(&verdict.upstream_execution_nonces)
        {
            return refuse("upstream_execution_nonces mismatch");
        }
    }
    Ok(())
}

/// Safe as a file name, and long enough not to come up twice.
pub(crate) fn is_nonce(s: &str) -> bool {
    (16..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

/// The directory a verification runs in, tagged with `verifier_workdir_nonce`.
///
/// Its `work` directory goes away with this value; the parent `<verifier_workdir_nonce>` marker
/// directory stays, so the same nonce is refused for good, including after a restart.
#[derive(Debug)]
pub struct FreshWorkdir {
    nonce: String,
    work_path: PathBuf,
}

impl FreshWorkdir {
    pub fn claim(runner_work_dir: &Path, grant: &SelfVerifyGrant) -> Result<Self> {
        Self::claim_nonce(runner_work_dir, &grant.verifier_workdir_nonce)
    }

    pub fn claim_nonce(runner_work_dir: &Path, nonce: &str) -> Result<Self> {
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
        fs::write(marker.join(".workdir_nonce"), format!("{nonce}\n"))?;
        let dir = marker.join("work");
        fs::create_dir(&dir)?;
        Ok(Self { nonce: nonce.to_owned(), work_path: fs::canonicalize(&dir)? })
    }

    pub fn path(&self) -> &Path {
        &self.work_path
    }

    pub fn nonce(&self) -> &str {
        &self.nonce
    }
}

impl Drop for FreshWorkdir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.work_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use VerificationTrustLevel::{IndependentVerified, SelfVerifiedSingleHost};

    fn grant() -> SelfVerifyGrant {
        SelfVerifyGrant {
            grant_id: "g-001".into(),
            assignment_id: "va-1".into(),
            job_kind: VerificationJobKind::NodeVerify,
            verifier_device_id: "mac-cert-2".into(),
            host_id: "h-1".into(),
            binding_generation: 3,
            trusted_toolchain_digest: "sha256:xcode-27.3-digest".into(),
            policy_generation: 7,
            upstream_host_ids: vec!["h-1".into()],
            upstream_execution_nonces: vec!["executor-nonce-0001".into(), "executor-nonce-0002".into()],
            verifier_workdir_nonce: "verifier-nonce-0001".into(),
        }
    }

    fn claim_ack_for(g: &SelfVerifyGrant) -> VerificationJobClaimAck {
        VerificationJobClaimAck {
            assignment_id: g.assignment_id.clone(),
            job_kind: g.job_kind,
            verifier_device_id: g.verifier_device_id.clone(),
            verifier_host_id: g.host_id.clone(),
            binding_generation: g.binding_generation,
            policy_generation: g.policy_generation,
            trusted_toolchain_digest: Some(g.trusted_toolchain_digest.clone()),
            upstream_execution_nonces: g.upstream_execution_nonces.clone(),
            verifier_workdir_nonce: g.verifier_workdir_nonce.clone(),
            grant_id: Some(g.grant_id.clone()),
            approved: true,
            reason: String::new(),
        }
    }

    fn lease(grant: Option<SelfVerifyGrant>) -> VerifyLeaseHosts {
        VerifyLeaseHosts {
            schema_version: Some(2),
            verifier_host_id: Some("h-1".into()),
            binding_generation: Some(3),
            upstream_host_ids: vec!["h-1".into()],
            unbound_upstream_devices: vec![],
            upstream_execution_nonces: grant
                .as_ref()
                .map(|g| g.upstream_execution_nonces.clone())
                .unwrap_or_default(),
            verifier_workdir_nonce: grant.as_ref().map(|g| g.verifier_workdir_nonce.clone()),
            policy_generation: Some(7),
            input_trust: Some(IndependentVerified),
            claim_ack: None,
            self_verify_grant: grant,
        }
    }

    fn check(
        change: impl Fn(&mut VerifierSite<'_>),
        lease: &VerifyLeaseHosts,
    ) -> std::result::Result<VerificationTrustLevel, String> {
        let toolchains = ["sha256:xcode-27.3-digest".to_owned()];
        let mut site = VerifierSite {
            device_id: "mac-cert-2",
            host_id: Some("h-1"),
            binding_generation: 3,
            os: "macos",
            trusted_toolchain_digests: &toolchains,
            policy_generation: 7,
            assignment_id: "va-1",
            job_kind: VerificationJobKind::NodeVerify,
            executor_device_id: "mac-cert-1",
        };
        change(&mut site);
        validate_verification_trust(&site, lease).map(|v| {
            assert_eq!(v.grant, lease.self_verify_grant);
            v.trust
        })
    }

    #[test]
    fn unbound_verifier_or_upstream_hosts_are_always_refused() {
        // Never treat two unbound devices as Ok(SelfVerifiedSingleHost, grant=None)!
        let e = check(|s| s.host_id = None, &VerifyLeaseHosts::default()).unwrap_err();
        assert!(e.contains("host_unbound"), "{e}");

        // Verifier bound, upstream hosts missing -> refused!
        let missing_upstream = VerifyLeaseHosts {
            verifier_host_id: Some("h-1".into()),
            upstream_host_ids: vec![],
            ..Default::default()
        };
        assert!(check(|_| {}, &missing_upstream).unwrap_err().contains("host_unbound"));

        // Verifier unbound (both site and lease None), upstream bound -> refused!
        let missing_verifier = VerifyLeaseHosts {
            verifier_host_id: None,
            upstream_host_ids: vec!["h-2".into()],
            ..Default::default()
        };
        assert!(check(|s| s.host_id = None, &missing_verifier).unwrap_err().contains("host_unbound"));

        // Explicit unbound upstream device -> refused even if another upstream is bound!
        let partial_unbound = VerifyLeaseHosts {
            verifier_host_id: Some("h-1".into()),
            upstream_host_ids: vec!["h-2".into()],
            unbound_upstream_devices: vec!["dev-unbound".into()],
            ..Default::default()
        };
        assert!(check(|_| {}, &partial_unbound).unwrap_err().contains("host_unbound"));
    }

    #[test]
    fn a_second_certificate_does_not_make_a_second_host() {
        assert!(check(|_| {}, &lease(None)).unwrap_err().contains("no grant"));
        assert!(check(|s| s.host_id = None, &lease(None)).is_err());
        assert!(check(|_| {}, &VerifyLeaseHosts { verifier_host_id: None, ..lease(None) }).is_err());
        let mut many = lease(None);
        many.upstream_host_ids.insert(0, "h-0".into());
        assert!(check(|_| {}, &many).is_err());
        assert!(check(|s| s.executor_device_id = "mac-cert-2", &VerifyLeaseHosts::default()).is_err());
    }

    #[test]
    fn a_valid_grant_gives_the_lower_trust_only() {
        let ok = lease(Some(grant()));
        assert_eq!(check(|_| {}, &ok), Ok(SelfVerifiedSingleHost));
        assert_eq!(check(|s| s.executor_device_id = "mac-cert-2", &ok), Ok(SelfVerifiedSingleHost));
    }

    #[test]
    fn every_field_of_the_grant_and_claim_ack_counts() {
        type Change = fn(&mut SelfVerifyGrant);
        let cases: [(&str, Change); 16] = [
            ("grant_id", |g| g.grant_id.clear()),
            ("assignment", |g| g.assignment_id = "va-2".into()),
            ("kind of job", |g| g.job_kind = VerificationJobKind::BuildCandidate),
            ("verifier_device_id", |g| g.verifier_device_id = "mac-cert-9".into()),
            ("another host", |g| g.host_id = "h-2".into()),
            ("binding_generation", |g| g.binding_generation = 2),
            ("trusted_toolchain_digest", |g| g.trusted_toolchain_digest = "sha256:other".into()),
            ("trusted_toolchain_digest", |g| g.trusted_toolchain_digest.clear()),
            ("policy generation", |g| g.policy_generation = 6),
            ("upstream hosts", |g| g.upstream_host_ids.clear()),
            ("upstream hosts", |g| g.upstream_host_ids.push("h-9".into())),
            ("collides", |g| g.upstream_execution_nonces.push(g.verifier_workdir_nonce.clone())),
            ("collides", |g| {
                g.upstream_execution_nonces = vec![g.verifier_workdir_nonce.to_ascii_uppercase()]
            }),
            ("collides", |g| g.upstream_execution_nonces.clear()),
            ("collides", |g| g.verifier_workdir_nonce = "../../../elsewhere/x".into()),
            ("collides", |g| g.upstream_execution_nonces = vec!["short".into()]),
        ];
        for (want, change) in cases {
            let mut g = grant();
            change(&mut g);
            let mut l = lease(Some(g.clone()));
            // Keep lease outer fields aligned with original valid lease so grant check triggers.
            l.binding_generation = Some(3);
            l.policy_generation = Some(7);
            l.upstream_host_ids = vec!["h-1".into()];
            l.verifier_workdir_nonce = None;
            l.upstream_execution_nonces.clear();
            let e = check(|_| {}, &l).unwrap_err();
            assert!(e.contains(want) && e.contains(ERR_SELF_VERIFY_FORBIDDEN), "{want}: {e}");
        }
        let ok = lease(Some(grant()));
        assert!(check(|s| s.policy_generation = 8, &ok).unwrap_err().contains("policy generation"));
        assert!(check(|s| s.binding_generation = 4, &ok).unwrap_err().contains("binding_generation"));
        assert!(check(|s| s.os = "linux", &ok).unwrap_err().contains("Mac"));
        assert!(check(|s| s.host_id = Some("h-2"), &ok).unwrap_err().contains("bound to"));

        // Claim ACK validation checks
        let toolchains = ["sha256:xcode-27.3-digest".to_owned()];
        let site = VerifierSite {
            device_id: "mac-cert-2",
            host_id: Some("h-1"),
            binding_generation: 3,
            os: "macos",
            trusted_toolchain_digests: &toolchains,
            policy_generation: 7,
            assignment_id: "va-1",
            job_kind: VerificationJobKind::NodeVerify,
            executor_device_id: "mac-cert-1",
        };
        let verdict = validate_verification_trust(&site, &ok).unwrap();
        let good_ack = claim_ack_for(&grant());
        assert!(validate_claim_ack(&site, &ok, &verdict, &good_ack).is_ok());

        let denied = VerificationJobClaimAck {
            approved: false,
            reason: "2nd mac came online".into(),
            ..good_ack.clone()
        };
        assert!(validate_claim_ack(&site, &ok, &verdict, &denied).unwrap_err().contains("2nd mac"));

        let wrong_nonce = VerificationJobClaimAck {
            verifier_workdir_nonce: "different-nonce-9999".into(),
            ..good_ack.clone()
        };
        assert!(validate_claim_ack(&site, &ok, &verdict, &wrong_nonce).is_err());

        let wrong_digest = VerificationJobClaimAck {
            trusted_toolchain_digest: Some("sha256:tampered".into()),
            ..good_ack.clone()
        };
        assert!(validate_claim_ack(&site, &ok, &verdict, &wrong_digest).is_err());

        let wrong_grant = VerificationJobClaimAck { grant_id: Some("g-999".into()), ..good_ack };
        assert!(validate_claim_ack(&site, &ok, &verdict, &wrong_grant).is_err());
    }

    #[test]
    fn independence_needs_bound_hosts_and_trust_never_rises() {
        let other = |l: VerifyLeaseHosts| VerifyLeaseHosts { upstream_host_ids: vec!["h-2".into()], ..l };
        assert_eq!(check(|_| {}, &other(lease(None))), Ok(IndependentVerified));
        for input_trust in [Some(SelfVerifiedSingleHost), None] {
            let l = VerifyLeaseHosts { input_trust, ..other(lease(None)) };
            assert_eq!(check(|_| {}, &l), Ok(SelfVerifiedSingleHost));
        }
        assert!(check(|_| {}, &other(lease(Some(grant())))).unwrap_err().contains("took no part"));
    }

    #[test]
    fn a_nonce_is_good_for_one_directory() {
        let dir = tempfile::tempdir().unwrap();
        let first = FreshWorkdir::claim(dir.path(), &grant()).unwrap();
        assert_eq!(first.nonce(), "verifier-nonce-0001");
        assert!(first.path().to_string_lossy().contains("verifier-nonce-0001"));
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
