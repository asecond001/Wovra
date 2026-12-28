//! Home: single authority for tasks, budget, leases, approvals and effects.

mod client;
mod effects;
mod exec;
mod lifecycle;
mod model;
mod tx;

pub use model::*;

use crate::Now;
use tx::Tx;
use wovra_protocol::{
    Digest32, Feed,
    v1::{self, ErrorCode, envelope::Body},
};

/// Identity established by the authenticated connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub workspace: String,
    pub device: String,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum RemoteOutcome {
    Done {
        receipt: String,
    },
    /// The remote definitively refused; nothing changed there.
    Refused,
    /// No usable answer. The write may or may not have happened.
    NoResponse,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum ProbeOutcome {
    Found {
        receipt: String,
    },
    /// Proven not to have happened *and* unable to happen later.
    ProvenAbsent,
    Indeterminate,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Input {
    /// First input ever: creates the workspace.
    Init {
        workspace: Box<Workspace>,
        devices: Vec<Device>,
    },
    /// Trusted local pairing result.
    AddDevice(Device),
    /// Any message from an authenticated peer.
    Message {
        from: Identity,
        body: Body,
    },
    /// A `Command::Submit` whose frozen `input`, `base`, and `needs` were resolved by Home BEFORE
    /// core dispatch while preserving the client's original `CommandFrame` payload digest for
    /// exact receipt idempotency (P0-4).
    SubmitEnriched {
        from: Identity,
        command_id: String,
        original_digest: Digest32,
        submit: Box<v1::Submit>,
    },
    Tick,
    /// The Home process started again on its own database.
    Restarted,
    /// The database was restored from a backup under a new Home identity.
    Restored {
        home_id: String,
    },
    /// A peer proved that a newer Home exists.
    ObservedHome {
        home_id: String,
        epoch: u64,
    },
    Verified {
        task: String,
        rev: u64,
        passed: bool,
    },
    Remote {
        action_id: String,
        outcome: RemoteOutcome,
    },
    Probe {
        action_id: String,
        outcome: ProbeOutcome,
    },
    /// Drop events up to `through`; state tables already hold their final values.
    Compact {
        feed: Feed,
        through: u64,
    },
}

/// Work for the host, to run only after the changes are durable. Every action can
/// be re-derived from persisted state, so losing one in a crash is recoverable.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Verify {
        task: String,
        rev: u64,
        manifest: String,
    },
    /// Perform the external write. The ledger already says `Sending`.
    CallRemote {
        action_id: String,
    },
    /// Ask the remote what happened. Never repeats the write.
    ProbeRemote {
        action_id: String,
    },
    /// Close connections, drop push targets, rotate exposed credentials.
    Disconnect {
        device: String,
    },
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Decision {
    pub changes: Vec<Change>,
    pub send: Vec<(String, Body)>,
    pub actions: Vec<Action>,
}

impl HomeState {
    /// Pure transition. Never fails: refusals are replies like any other.
    pub fn decide(&self, input: &Input, now: Now) -> Decision {
        let mut tx = Tx::new(self, now);
        match input {
            Input::Init { workspace, devices } => {
                if self.workspace.is_none() {
                    tx.put_workspace((**workspace).clone());
                    devices.iter().for_each(|d| tx.log(Change::Device(d.clone())));
                }
            }
            Input::AddDevice(d) => {
                // A revoked id never comes back; re-pairing creates a new device.
                if !self.devices.contains_key(&d.id) {
                    tx.log(Change::Device(d.clone()));
                }
            }
            Input::Message { from, body } => return self.on_message(tx, from, body),
            Input::SubmitEnriched {
                from,
                command_id,
                original_digest,
                submit,
            } => {
                let Some(device) = self.active_device(from) else {
                    return Decision {
                        send: vec![(
                            from.device.clone(),
                            Body::Error(
                                Reject::new(ErrorCode::Revoked, "device is not authorised")
                                    .into_error(command_id),
                            ),
                        )],
                        ..Decision::default()
                    };
                };
                return client::command_enriched(
                    self,
                    tx,
                    device,
                    command_id,
                    *original_digest,
                    submit,
                );
            }
            Input::Tick => {
                lifecycle::expire(&mut tx);
                lifecycle::dispatch(&mut tx);
            }
            Input::Restarted => lifecycle::restarted(&mut tx),
            Input::Restored { home_id } => lifecycle::restored(&mut tx, home_id),
            Input::ObservedHome { home_id, epoch } => lifecycle::observed_home(&mut tx, home_id, *epoch),
            Input::Verified { task, rev, passed } => lifecycle::verified(&mut tx, task, *rev, *passed),
            Input::Remote { action_id, outcome } => effects::remote(&mut tx, action_id, outcome),
            Input::Probe { action_id, outcome } => effects::probed(&mut tx, action_id, outcome),
            Input::Compact { feed, through } => {
                let name = feed.to_string();
                if let Some(mut f) = tx.existing_feed(&name) {
                    let through = (*through).min(f.seq);
                    if through > f.trimmed {
                        f.trimmed = through;
                        tx.put_feed(&name, f);
                        tx.log(Change::TrimEvents { feed: name, through });
                    }
                }
            }
        }
        tx.finish()
    }

    fn on_message<'a>(&'a self, mut tx: Tx<'a>, from: &Identity, body: &Body) -> Decision {
        let refuse = |code, ref_id: &str, msg: &str| Decision {
            send: vec![(from.device.clone(), Body::Error(Reject::new(code, msg).into_error(ref_id)))],
            ..Decision::default()
        };
        let Some(device) = self.active_device(from) else {
            return refuse(ErrorCode::Revoked, "", "device is not authorised");
        };
        match body {
            Body::Hello(h) => {
                if !h.versions.contains(&wovra_protocol::PROTOCOL_VERSION) {
                    return refuse(ErrorCode::Unsupported, "", "no common protocol version");
                }
                if let Some(k) = &h.known_home {
                    lifecycle::observed_home(&mut tx, &k.home_id, k.epoch);
                }
                let w = tx.ws();
                let max = wovra_protocol::DEFAULT_MAX_FRAME as u32;
                let welcome = v1::Welcome {
                    version: wovra_protocol::PROTOCOL_VERSION,
                    features: wovra_protocol::negotiated_features(&h.features).into_iter().collect(),
                    max_frame_bytes: if h.max_frame_bytes == 0 { max } else { h.max_frame_bytes.min(max) },
                    home: Some(v1::HomeIdentity { home_id: w.home_id.clone(), epoch: w.epoch }),
                    mode: w.mode as i32,
                };
                tx.reply(&device.id, Body::Welcome(welcome));
                tx.finish()
            }
            Body::Command(frame) => client::command(self, tx, device, frame),
            Body::Query(q) => {
                let outcome = client::query(self, device, &q.command_id);
                tx.reply(
                    &device.id,
                    Body::QueryResult(v1::QueryResult {
                        command_id: q.command_id.clone(),
                        outcome: Some(outcome),
                    }),
                );
                tx.finish()
            }
            Body::Heartbeat(_)
            | Body::Claimed(_)
            | Body::Started(_)
            | Body::Renew(_)
            | Body::Chunk(_)
            | Body::Wait(_)
            | Body::EffectRequest(_)
            | Body::Complete(_)
            | Body::AttemptReport(_)
            | Body::InputRead(_) => {
                if !device.roles.contains(&Role::Execute) {
                    return refuse(ErrorCode::PermissionDenied, "", "not a runner");
                }
                exec::runner_message(&mut tx, device, body);
                tx.finish()
            }
            Body::EffectRequestV2(_) | Body::LeadOutcomeReport(_) => {
                refuse(ErrorCode::Unsupported, "", "this Home does not execute this message yet")
            }
            _ => refuse(ErrorCode::InvalidMessage, "", "unexpected message for Home"),
        }
    }

    /// The device behind an authenticated identity, unless revoked or foreign.
    pub fn active_device(&self, id: &Identity) -> Option<&Device> {
        if self.workspace.as_ref()?.id != id.workspace {
            return None;
        }
        self.devices.get(&id.device).filter(|d| !d.revoked)
    }

    /// Read authorisation for a feed; hosts must call it before serving any page.
    pub fn authorize_read(&self, id: &Identity, feed: &Feed) -> Result<(), Reject> {
        let ok = self.active_device(id).is_some_and(|d| can_read(d, feed));
        if ok { Ok(()) } else { Err(Reject::new(ErrorCode::Revoked, "feed is not authorised")) }
    }

    /// Actions implied by persisted state, for a host that lost its memory.
    pub fn pending_actions(&self) -> Vec<Action> {
        let mut out = vec![];
        for id in &self.live_tasks {
            let t = &self.tasks[id];
            if t.state == v1::TaskState::Verifying {
                out.push(Action::Verify { task: t.id.clone(), rev: t.rev, manifest: t.manifest.clone() });
            }
        }
        for e in self.effects.values().filter(|e| e.state == v1::EffectState::Unknown) {
            out.push(Action::ProbeRemote { action_id: e.action_id.clone() });
        }
        out
    }
}

/// Whether a device may see a feed. The single rule for reads and generations.
pub fn can_read(d: &Device, feed: &Feed) -> bool {
    !d.revoked
        && d.roles.contains(&Role::Read)
        && match feed {
            // Both span every session.
            Feed::Directory | Feed::Approvals => d.access == Access::All,
            Feed::Session(s) | Feed::Graph(s) | Feed::ApprovalsSession(s) => d.access.covers(s),
            // Not tied to one session, so a device limited to some sessions gets none of it.
            Feed::MemoryUser | Feed::MemoryProject(_) | Feed::MemoryTask(_) => d.access == Access::All,
        }
}

pub(crate) fn digest32(b: &[u8]) -> Digest32 {
    b.try_into().unwrap_or([0; 32])
}
