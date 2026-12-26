//! Simulated runners, clients, network and remote service around the real core
//! and the real SQLite stores. Everything is derived from a seed.

pub mod bench;
pub mod dataset;
pub mod drills;
pub mod rng;
pub mod samples;
pub mod scenarios;
pub mod trace;
pub mod world;

use std::collections::{BTreeMap, BTreeSet};
use wovra_core::home::{Access, Device, Limits, Role, Workspace};
use wovra_protocol::v1::HomeMode;

pub const WS: &str = "w1";

pub fn workspace(budget: u64) -> Workspace {
    Workspace {
        id: WS.into(),
        home_id: "home-a".into(),
        epoch: (1 << 32) | 1,
        mode: HomeMode::Active,
        policy_generation: 1,
        budget_total: budget,
        budget_reserved: 0,
        budget_spent: 0,
        next_queue_no: 1,
        next_approval_no: 1,
        limits: Limits::default(),
    }
}

pub fn controller(id: &str) -> Device {
    Device {
        id: id.into(),
        user: "u1".into(),
        roles: BTreeSet::from([Role::Read, Role::Submit, Role::Approve, Role::Manage]),
        access: Access::All,
        revoked: false,
    }
}

pub fn runner(id: &str) -> Device {
    Device {
        id: id.into(),
        user: "u1".into(),
        roles: BTreeSet::from([Role::Execute]),
        access: Access::All,
        revoked: false,
    }
}

pub type Counts = BTreeMap<&'static str, u64>;

/// Assertion that carries the seed, so any failure can be replayed.
#[macro_export]
macro_rules! check {
    ($cond:expr, $($arg:tt)+) => {
        if !$cond { return Err(format!($($arg)+)); }
    };
}
