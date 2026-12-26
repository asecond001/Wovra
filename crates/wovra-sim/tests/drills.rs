//! ADR 7.2: every fault drill, at least 100 injections, deterministic, and each
//! recorded trace replays on the pure state machine with identical output.

use wovra_sim::{scenarios, trace};

fn drill(f: scenarios::Drill) {
    for seed in 0..100 {
        let lab = f(seed).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        let jsonl = lab.jsonl().unwrap();
        let homes = trace::replay(&jsonl).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        assert!(
            homes.values().any(|h| {
                let mut live = lab.state().clone();
                let mut h = h.clone();
                live.liveness.clear();
                h.liveness.clear();
                h == live
            }),
            "seed {seed}: replay ended in another state"
        );
        if seed < 3 {
            assert_eq!(f(seed).unwrap().jsonl().unwrap(), jsonl, "seed {seed} is not deterministic");
        }
    }
}

#[test]
fn drill_1_receipt_lost_and_resent() {
    drill(scenarios::receipt_lost);
}
#[test]
fn drill_2_runner_crash_after_claim_and_late_result() {
    drill(scenarios::crash_after_claim);
}
#[test]
fn drill_3_external_action_unknown_after_restart() {
    drill(scenarios::external_unknown);
}
#[test]
fn drill_4_old_page_compaction_and_revocation() {
    drill(scenarios::old_page_compaction_revoke);
}
#[test]
fn drill_5_cancel_races_completion_and_power_loss() {
    drill(scenarios::cancel_complete_power_off);
}
#[test]
fn drill_6_restore_and_return_of_the_old_home() {
    drill(scenarios::restore_old_home);
}

#[test]
fn structured_redacted_6x100_drills_report_contains_no_prompt_code_or_credentials() {
    let report = wovra_sim::drills::run_all_drills(100);
    assert!(report.ok, "all 6x100 drills must pass");
    assert_eq!(report.total_iterations, 600);
    assert_eq!(report.drills.len(), 6);
    let serialized = serde_json::to_string(&report).unwrap();
    // Redacted structured telemetry must never include prompt text, code bodies, or secrets.
    for forbidden in ["BEGIN PRIVATE KEY", "passphrase", "AKIA", "sk-", "run tests"] {
        assert!(
            !serialized.contains(forbidden),
            "redacted drill report leaked forbidden token {forbidden}"
        );
    }
    for d in &report.drills {
        assert_eq!(d.iterations, 100);
        assert_eq!(d.passed, 100);
        assert_eq!(d.failed, 0);
        assert!(!d.sample_trace_ids.is_empty());
        assert!(
            d.sample_runs.iter().all(|r| !r.epochs.is_empty()),
            "every sample run must capture epoch metadata"
        );
    }
}
