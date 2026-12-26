//! Behaviour of the whole engine against real Git repositories, a real SQLite store and real
//! child processes. Every rejection is matched by its stable error code.

#![cfg(unix)]

mod adapters;
mod codex;
mod graph;
mod integrate;
mod memory;
mod state;
mod support;
