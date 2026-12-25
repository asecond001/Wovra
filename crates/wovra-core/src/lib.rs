//! Wovra's deterministic core. Nothing here reads a clock, a random source, a
//! file or a socket: time and verified identity are explicit inputs, and every
//! result is returned as data for the host to persist and then carry out.
//!
//! * [`home`]: the authority. `HomeState::decide(input, now)` returns the changes
//!   to commit atomically plus the messages and actions to perform *afterwards*.
//! * [`runner`]: the runner-side claim ledger and stop line.
//! * [`replica`]: local projection, coverage, tombstones, drafts and outbox.

pub mod digest;
pub mod home;
pub mod replica;
pub mod runner;

/// Explicit time. Leases use the monotonic clock of the current Home process;
/// approvals must survive restarts, so they use wall time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Now {
    pub mono_ms: u64,
    pub wall_ms: u64,
}

/// Epoch layout: the incarnation (bumped by restore) dominates the restart count.
pub fn incarnation(epoch: u64) -> u64 {
    epoch >> 32
}
pub fn next_incarnation(epoch: u64) -> u64 {
    ((incarnation(epoch) + 1) << 32) | 1
}
