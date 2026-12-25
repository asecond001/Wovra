use std::{io::Write, path::Path, process::ExitCode, time::Instant};
use wovra_core::replica::{IntentState, ReplicaTx, save_intent};
use wovra_protocol::v1::{FollowUp, command::Kind};
use wovra_sim::{bench, samples, scenarios::DRILLS, trace, world};
use wovra_store::{Durability, ReplicaDb, StoreError};

const HELP: &str = "wovra-sim <command>
  fuzz           [--steps 1000000] [--seed 1] [--episode 5000]   random fault simulation
  drills         [--seeds 100]                                   the six fault drills
  bench          [--blocks 100000] [--json FILE]                 consistency and latency
  export-replica --output FILE [--blocks 100000] [--gap LO-HI]   build 100k-block Replica DB
  samples        [--check]                                       write or verify golden files
  replay         FILE...                                         replay recorded traces";

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn number(args: &[String], name: &str, default: u64) -> Result<u64, String> {
    flag(args, name).map_or(Ok(default), |v| v.parse().map_err(|_| format!("{name}: not a number: {v}")))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (cmd, rest) = args.split_first().map_or(("", &[][..]), |(c, r)| (c.as_str(), r));
    let result = match cmd {
        "fuzz" => fuzz(rest),
        "drills" => drills(rest),
        "bench" => run_bench(rest),
        "export-replica" => export_replica(rest),
        "samples" => run_samples(rest),
        "replay" => replay(rest),
        "crash-child" => crash_child(rest),
        _ => Err(HELP.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn fuzz(a: &[String]) -> Result<(), String> {
    let (steps, seed, episode) =
        (number(a, "--steps", 1_000_000)?, number(a, "--seed", 1)?, number(a, "--episode", 5_000)?.max(1));
    let t = Instant::now();
    let counts = world::run(seed, steps, episode)?;
    for (k, v) in &counts {
        println!("{v:>10}  {k}");
    }
    println!("OK: {steps} steps, seed {seed}, {:.1} s, no violation", t.elapsed().as_secs_f64());
    Ok(())
}

fn drills(a: &[String]) -> Result<(), String> {
    let seeds = number(a, "--seeds", 100)?;
    for (name, drill) in DRILLS {
        for seed in 0..seeds {
            let lab = drill(seed).map_err(|e| format!("{name} seed {seed}: {e}"))?;
            trace::replay(&lab.jsonl()?).map_err(|e| format!("{name} seed {seed} replay: {e}"))?;
        }
        println!("OK  {name}: {seeds} injections, traces replay identically");
    }
    Ok(())
}

fn run_bench(a: &[String]) -> Result<(), String> {
    let r = bench::run(number(a, "--blocks", bench::default_blocks())?)?;
    let json = serde_json::to_string_pretty(&r).map_err(|e| e.to_string())?;
    let c = &r.consistency;
    println!("{} build, seed {}, {} blocks, {} items", r.build, c.seed, c.blocks, c.items);
    println!("home       {}", c.home_digest);
    println!("paged      {}", c.paged_replica_digest);
    println!("compacted  {}", c.compacted_replica_digest);
    println!("(all access {}, different as expected)", c.full_access_digest);
    println!(
        "build {:.1} s, full sync {:.2} s, {} replies, {:.1} MiB; replica file {:.1} MiB\n",
        c.build_s, c.paged_sync_s, c.sync_replies, c.sync_mib, r.replica_db_mib
    );
    println!("{:<44}{:>7}{:>11}{:>11}{:>11}{:>11}", "microseconds", "n", "p50", "p95", "p99", "max");
    for l in &r.latency {
        println!(
            "{:<44}{:>7}{:>11.1}{:>11.1}{:>11.1}{:>11.1}",
            l.name, l.samples, l.p50_us, l.p95_us, l.p99_us, l.max_us
        );
    }
    if let Some(f) = flag(a, "--json") {
        std::fs::write(f, json + "\n").map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn run_samples(a: &[String]) -> Result<(), String> {
    if a.iter().any(|x| x == "--check") {
        for (name, bytes) in samples::files()? {
            let disk = std::fs::read(samples::dir().join(&name)).map_err(|e| format!("{name}: {e}"))?;
            if disk != bytes {
                return Err(format!("{name} is out of date; run `wovra-sim samples`"));
            }
        }
        println!("OK: samples are current");
    } else {
        println!("wrote {} files to {}", samples::write()?, samples::dir().display());
    }
    Ok(())
}

fn replay(files: &[String]) -> Result<(), String> {
    for f in files {
        let text = std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?;
        trace::replay(&text).map_err(|e| format!("{f}: {e}"))?;
        println!("OK  {f}: {} inputs", text.lines().count());
    }
    Ok(())
}

/// Builds the fixed-seed 100k-block dataset and writes a synced SQLite Replica
/// database to `--output`, optionally carving out an explicit coverage gap
/// (`--gap LO-HI`) so shells can verify explicit gap rendering on real data.
fn export_replica(a: &[String]) -> Result<(), String> {
    use wovra_protocol::Feed;
    use wovra_sim::dataset::{self, BLOCKS, SESSION, sync};

    let output = flag(a, "--output").ok_or("--output FILE is required")?;
    let blocks = number(a, "--blocks", BLOCKS)?;
    let gap = match flag(a, "--gap") {
        Some(spec) => {
            let (lo, hi) = spec.split_once('-').ok_or("--gap expects LO-HI")?;
            let lo: u64 = lo.parse().map_err(|_| format!("bad gap start: {lo}"))?;
            let hi: u64 = hi.parse().map_err(|_| format!("bad gap end: {hi}"))?;
            if lo == 0 || lo > hi || hi > blocks {
                return Err(format!("gap {lo}-{hi} out of range 1..={blocks}"));
            }
            Some((lo, hi))
        }
        None => None,
    };

    let out_path = Path::new(&output);
    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    for suffix in ["", "-wal", "-shm"] {
        let mut os = out_path.as_os_str().to_os_string();
        os.push(suffix);
        let _ = std::fs::remove_file(Path::new(&os));
    }

    let t = Instant::now();
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (home, _now) = dataset::build(&dir.path().join("home"), blocks)?;
    let mut db = ReplicaDb::open(out_path, Durability::Off).map_err(|e| e.to_string())?;
    let feeds = [Feed::session(SESSION)];
    let stats = sync(&home, &mut db, "phone", &feeds, 200)?;

    if let Some((lo, hi)) = gap {
        db.write::<_, StoreError>(|t| {
            let mut cov = t.coverage(SESSION)?;
            for ord in lo..=hi {
                if let Some(mut row) = t.block(SESSION, ord)? {
                    row.present = false;
                    row.text.clear();
                    t.put_block(&row)?;
                }
                cov.remove(ord);
            }
            t.set_coverage(SESSION, &cov)?;
            Ok(())
        })
        .map_err(|e| e.to_string())?;
    }
    db.scrub().map_err(|e| e.to_string())?;
    drop(db);

    // Reopen once with Durability::Full to leave clean headers and checkpointed file.
    let db = ReplicaDb::open(out_path, Durability::Full).map_err(|e| e.to_string())?;
    let s = db.session_stats(SESSION).map_err(|e| e.to_string())?;
    let _ = db.scrub();
    let size_mib = std::fs::metadata(out_path).map_err(|e| e.to_string())?.len() as f64 / 1048576.0;
    println!(
        "exported {} ({:.2} MiB) in {:.2}s: session={}, present={}, max_ord={}, gaps={}, sync_replies={}",
        out_path.display(),
        size_mib,
        t.elapsed().as_secs_f64(),
        SESSION,
        s.present_blocks,
        s.max_ord,
        s.gap_count,
        stats.round_trips
    );
    Ok(())
}

/// Saves intents forever, reporting each one only after its commit returned. The
/// parent test kills this process with SIGKILL at a random moment.
fn crash_child(a: &[String]) -> Result<(), String> {
    let path = a.first().ok_or("path")?;
    let mut db = ReplicaDb::open(Path::new(path), Durability::Full).map_err(|e| e.to_string())?;
    let start = db.read(|t| Ok(t.intents(&IntentState::ALL)?.len())).map_err(|e| e.to_string())?;
    let mut out = std::io::stdout().lock();
    for n in start.. {
        let id = format!("k{n}");
        db.write::<_, StoreError>(|t| {
            let kind = Kind::FollowUp(FollowUp { task: id.clone(), expected_rev: 1, text: id.clone() });
            save_intent(t, &id, "s1", kind).map_err(|e| StoreError::Corrupt(format!("{e:?}")))
        })
        .map_err(|e| e.to_string())?;
        writeln!(out, "{id}").and_then(|()| out.flush()).map_err(|e| e.to_string())?;
    }
    Ok(())
}
