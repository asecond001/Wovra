//! Compiles the `.proto` with protox (pure Rust), so no `protoc` binary is needed.
use prost::Message;
use std::{env, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto = "proto/wovra/v1/wovra.proto";
    println!("cargo:rerun-if-changed={proto}");
    let set = protox::compile([proto], ["proto"])?;
    let bytes = set.encode_to_vec();
    let mut config = prost_build::Config::new();
    config.btree_map(["."]);
    // The large events, so that they do not enlarge every other message.
    for event in ["memory_changed", "memory_proposal_changed", "lead_outcome", "approval_v2_changed"] {
        config.boxed(format!(".wovra.v1.Event.kind.{event}"));
    }
    config.compile_fds(set)?;
    pbjson_build::Builder::new().register_descriptors(&bytes)?.btree_map(["."]).build(&[".wovra.v1"])?;
    // Swift and TypeScript generators can consume the same descriptor set.
    fs::write(PathBuf::from(env::var("OUT_DIR")?).join("wovra.fds"), bytes)?;
    Ok(())
}
