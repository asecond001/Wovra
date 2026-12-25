//! Compiles `local.proto` with protox (pure Rust), so no `protoc` binary is needed.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto = "proto/wovra/local/v1/local.proto";
    println!("cargo:rerun-if-changed={proto}");
    let set = protox::compile([proto], ["proto"])?;
    prost_build::Config::new().compile_fds(set)?;
    Ok(())
}
