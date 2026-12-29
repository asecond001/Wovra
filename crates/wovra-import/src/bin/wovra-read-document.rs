//! What `wovrad --read-lody-document` does, as a program of its own for tests and tools.

use std::{alloc::System, process::ExitCode};
use wovra_import::{LimitedAllocator, serve_document};

#[global_allocator]
static MEMORY: LimitedAllocator = LimitedAllocator::new(System, usize::MAX);

fn main() -> ExitCode {
    serve_document(&MEMORY)
}
