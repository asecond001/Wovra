//! The real `wovrad` binary as a child process: single instance, socket safety, crash
//! recovery, workspace binding and the `m1.*` contract the desktop relies on.

mod contract;
mod process;
mod support;
