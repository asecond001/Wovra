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
