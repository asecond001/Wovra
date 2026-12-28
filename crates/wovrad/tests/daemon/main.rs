//! The real `wovrad` binary as a child process: single instance, socket safety, crash
//! recovery, workspace binding and the `m1.*` contract the desktop relies on.

#![cfg(unix)]

mod contract;
mod process;
mod role;
mod support;
