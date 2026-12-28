use std::{
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    time::Duration,
};
use wovra_core::replica::ReplicaTx;
use wovra_sim::{bench, dataset, rng::Rng, samples, world};
use wovra_store::{Durability, ReplicaDb};

/// `WOVRA_FUZZ_STEPS=1000000 cargo test --release` runs the full count.
#[test]
fn random_faults_lose_no_confirmed_intent() {
    let env = |k: &str, d: u64| std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
    let (steps, seed) = (env("WOVRA_FUZZ_STEPS", 50_000), env("WOVRA_FUZZ_SEED", 1));
    let counts = world::run(seed, steps, 5_000).unwrap();
    // A run in which nothing went wrong would prove nothing.
    for what in [
        "dropped packets",
        "duplicated packets",
        "home crashes at commit",
        "client crashes at commit",
        "runner restarts",
        "compactions",
        "access changes",
        "tasks succeeded under faults",
        "intents verified",
    ] {
        assert!(counts.get(what).copied().unwrap_or(0) > 0, "never exercised: {what}");
    }
    assert_eq!(counts["steps"], steps);
}

#[test]
fn hundred_thousand_blocks_have_equal_digests() {
    let dir = tempfile::tempdir().unwrap();
    let c = bench::consistency(dir.path(), dataset::BLOCKS).unwrap();
    assert_eq!(c.blocks, 100_000);
    assert_eq!(c.home_digest, c.paged_replica_digest);
    assert_eq!(c.home_digest, c.compacted_replica_digest);
    // The seed fixes the data set; a change here is a change of format.
    assert_eq!(c.home_digest, include_str!("dataset.digest").trim());
}

#[test]
fn golden_files_are_current() {
    for (name, bytes) in samples::files().unwrap() {
        let disk = std::fs::read(samples::dir().join(&name)).unwrap();
        let matches = if name.ends_with(".jsonl") {
            let normalized: Vec<u8> = disk
                .windows(2)
                .enumerate()
                .filter_map(|(i, w)| {
                    if w == b"\r\n" {
                        None
                    } else {
                        Some(disk[i])
                    }
                })
                .chain(disk.last().copied())
                .collect();
            normalized == bytes
        } else {
            disk == bytes
        };
        assert!(matches, "{name} is out of date; run `wovra-sim samples`");
    }
}

/// Real processes, real SIGKILL: whatever was acknowledged is on disk.
#[test]
fn sigkill_never_loses_an_acknowledged_intent() {
    use std::sync::mpsc;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r.db");
    let mut rng = Rng::new(9);
    let mut acknowledged = vec![];
    for round in 0..15 {
        let mut child = Command::new(env!("CARGO_BIN_EXE_wovra-sim"))
            .arg("crash-child")
            .arg(&path)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let out = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel::<String>();
        let reader = std::thread::spawn(move || {
            let mut lines = Vec::new();
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                let _ = tx.send(line.clone());
                lines.push(line);
            }
            lines
        });
        // Wait for at least `target` real Durability::Full commits from the child before killing it
        // mid-flight (with a 10s safety deadline so slow virtualized CI disks never kill before commit).
        let target = rng.range(4, 8) as usize;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut seen = 0usize;
        while seen < target {
            let Some(rem) = deadline.checked_duration_since(std::time::Instant::now()) else {
                break;
            };
            match rx.recv_timeout(rem) {
                Ok(_) => seen += 1,
                Err(_) => break,
            }
        }
        assert!(
            seen >= target,
            "round {round}: crash-child only acknowledged {seen}/{target} commits before timeout"
        );
        // Brief random jitter so kill lands mid-commit on subsequent writes.
        std::thread::sleep(Duration::from_millis(rng.range(0, 15)));
        child.kill().unwrap();
        child.wait().unwrap();
        acknowledged.extend(reader.join().unwrap());
        let db = ReplicaDb::open(&path, Durability::Full).unwrap();
        db.read(|t| {
            for id in &acknowledged {
                assert!(t.intent(id)?.is_some(), "{id} was acknowledged and lost");
            }
            Ok(())
        })
        .unwrap();
    }
    assert!(acknowledged.len() > 50, "only {} commits", acknowledged.len());
}
