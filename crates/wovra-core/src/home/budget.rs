//! Conserving budget ledger (ADR-002 §1.4).
//!
//! One command freezes one parent budget. Every attempt
//! gets an exclusive share of it. What nobody can account for stays locked until a
//! person or a late usage report settles it; it is never assumed to be unspent.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParentBudget {
    pub id: String,
    /// Empty for commands that do not go through a Buddy.
    pub buddy_id: String,
    pub command_id: String,
    /// Prices are frozen with the budget, so a later price list cannot change what was approved.
    pub pricing_version: String,
    pub total: u64,
    /// What settled shares used.
    pub spent: u64,
    /// The full size of every share that is not settled.
    pub reserved: u64,
    pub closed: bool,
}

impl ParentBudget {
    pub fn free(&self) -> u64 {
        self.total.saturating_sub(self.spent).saturating_sub(self.reserved)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AllowanceState {
    Open,
    /// Locked at its full size: no new requests, no automatic retry.
    CostUnknown,
    Settled,
}

/// The exclusive share of one attempt or assignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubAllowance {
    pub holder: String,
    pub parent: String,
    /// The task it was spent for, across attempts.
    pub task: String,
    pub allowance_gen: u64,
    pub granted: u64,
    pub used: u64,
    pub state: AllowanceState,
    /// The part no request accounts for has been settled.
    pub remainder_resolved: bool,
    /// True once a usage report exceeded a hold or grant; keeps the share locked until reconciled.
    #[serde(default)]
    pub overrun_detected: bool,
    /// Total overrun units reported for audit/reconciliation.
    #[serde(default)]
    pub overrun_units: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequestState {
    Held,
    Unknown,
    Settled,
}

/// One upstream request. Its id is stable across resends and unrelated to telemetry numbering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetRequest {
    pub holder: String,
    pub request_id: String,
    pub held: u64,
    pub charged: u64,
    pub state: RequestState,
}

/// One usage event, identified by `(attempt_id, usage_seq)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageRecord {
    pub holder: String,
    pub usage_seq: u64,
    pub request_id: String,
    pub units: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BudgetRow {
    Parent(ParentBudget),
    Allowance(SubAllowance),
    Request(BudgetRequest),
    Usage(UsageRecord),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetError {
    NotFound,
    /// The same id with different content.
    IdReused,
    /// This request was already sent; sending it again could charge twice.
    RequestUsed,
    Exceeded,
    /// More was used than was held for it.
    Overflow,
    CostUnknown,
    /// The Buddy is still working on an earlier command.
    BuddyBusy,
    Closed,
}

impl BudgetError {
    pub fn text(self) -> &'static str {
        match self {
            BudgetError::NotFound => "no such budget entry",
            BudgetError::IdReused => "budget id was used for different content",
            BudgetError::RequestUsed => "request was already sent",
            BudgetError::Exceeded => "budget is not sufficient",
            BudgetError::Overflow => "usage exceeds what was held for it",
            BudgetError::CostUnknown => "cost is unknown",
            BudgetError::BuddyBusy => "the Buddy is still working on an earlier command",
            BudgetError::Closed => "budget entry is closed",
        }
    }
}

type R = Result<Vec<BudgetRow>, BudgetError>;

/// Every operation either fails without a trace or returns the rows it changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BudgetLedger {
    pub parents: BTreeMap<String, ParentBudget>,
    pub allowances: BTreeMap<String, SubAllowance>,
    pub requests: BTreeMap<(String, String), BudgetRequest>,
    pub usage: BTreeMap<(String, u64), UsageRecord>,
}

impl BudgetLedger {
    pub fn apply(&mut self, row: &BudgetRow) {
        match row.clone() {
            BudgetRow::Parent(p) => {
                self.parents.insert(p.id.clone(), p);
            }
            BudgetRow::Allowance(a) => {
                self.allowances.insert(a.holder.clone(), a);
            }
            BudgetRow::Request(r) => {
                self.requests.insert((r.holder.clone(), r.request_id.clone()), r);
            }
            BudgetRow::Usage(u) => {
                self.usage.insert((u.holder.clone(), u.usage_seq), u);
            }
        }
    }

    fn commit(&mut self, rows: Vec<BudgetRow>) -> R {
        rows.iter().for_each(|r| self.apply(r));
        Ok(rows)
    }

    pub fn requests_of<'a>(&'a self, holder: &str) -> impl Iterator<Item = &'a BudgetRequest> + 'a {
        self.requests
            .range((holder.to_owned(), String::new())..)
            .take_while({
                let holder = holder.to_owned();
                move |(k, _)| k.0 == holder
            })
            .map(|(_, r)| r)
    }

    fn outstanding(&self, holder: &str) -> Option<u64> {
        self.requests_of(holder)
            .filter(|r| r.state != RequestState::Settled)
            .try_fold(0u64, |sum, r| sum.checked_add(r.held))
    }

    /// The part of a share that neither usage nor an outstanding request explains.
    pub fn remainder(&self, holder: &str) -> Option<u64> {
        let a = self.allowances.get(holder)?;
        a.granted.checked_sub(a.used)?.checked_sub(self.outstanding(holder)?)
    }

    /// Freezes the budget of one command, once.
    pub fn open_parent(
        &mut self,
        id: &str,
        buddy_id: &str,
        command_id: &str,
        pricing_version: &str,
        total: u64,
    ) -> R {
        if let Some(p) = self.parents.get(id) {
            let same = p.buddy_id == buddy_id
                && p.command_id == command_id
                && p.pricing_version == pricing_version
                && p.total == total;
            return if same { Ok(vec![]) } else { Err(BudgetError::IdReused) };
        }
        if !buddy_id.is_empty() && self.parents.values().any(|p| !p.closed && p.buddy_id == buddy_id) {
            return Err(BudgetError::BuddyBusy);
        }
        self.commit(vec![BudgetRow::Parent(ParentBudget {
            id: id.to_owned(),
            buddy_id: buddy_id.to_owned(),
            command_id: command_id.to_owned(),
            pricing_version: pricing_version.to_owned(),
            total,
            spent: 0,
            reserved: 0,
            closed: false,
        })])
    }

    pub fn close_parent(&mut self, id: &str) -> R {
        let mut p = self.parents.get(id).cloned().ok_or(BudgetError::NotFound)?;
        if p.reserved != 0 {
            return Err(BudgetError::CostUnknown);
        }
        if p.closed {
            return Ok(vec![]);
        }
        p.closed = true;
        self.commit(vec![BudgetRow::Parent(p)])
    }

    /// Moves `units` from the parent to one holder. A holder gets exactly one share, ever.
    pub fn grant(&mut self, parent: &str, holder: &str, task: &str, allowance_gen: u64, units: u64) -> R {
        if units == 0 {
            return Err(BudgetError::Exceeded);
        }
        self.grant_inner(parent, holder, task, allowance_gen, units)
    }

    /// Allocates a bounded share (or explicit checked zero-cost accounting entry) for an internal job
    /// (`NodeVerify`, `ComposeBaseline`, `BuildCandidate`, `IntegrateGraph`) under the frozen parent budget.
    pub fn grant_job(&mut self, parent: &str, holder: &str, task: &str, allowance_gen: u64, units: u64) -> R {
        self.grant_inner(parent, holder, task, allowance_gen, units)
    }

    fn grant_inner(&mut self, parent: &str, holder: &str, task: &str, allowance_gen: u64, units: u64) -> R {
        let mut p = self.parents.get(parent).cloned().ok_or(BudgetError::NotFound)?;
        if p.closed {
            return Err(BudgetError::Closed);
        }
        if self.allowances.contains_key(holder) {
            return Err(BudgetError::IdReused);
        }
        let reserved = p.reserved.checked_add(units).ok_or(BudgetError::Exceeded)?;
        let committed = p.spent.checked_add(reserved).ok_or(BudgetError::Exceeded)?;
        if committed > p.total {
            return Err(BudgetError::Exceeded);
        }
        p.reserved = reserved;
        let a = SubAllowance {
            holder: holder.to_owned(),
            parent: parent.to_owned(),
            task: task.to_owned(),
            allowance_gen,
            granted: units,
            used: 0,
            state: AllowanceState::Open,
            remainder_resolved: false,
            overrun_detected: false,
            overrun_units: 0,
        };
        self.commit(vec![BudgetRow::Parent(p), BudgetRow::Allowance(a)])
    }

    /// Reserves an upper bound for one request before it is sent.
    pub fn hold(&mut self, holder: &str, request_id: &str, units: u64) -> R {
        let a = self.allowances.get(holder).ok_or(BudgetError::NotFound)?;
        if let Some(r) = self.requests.get(&(holder.to_owned(), request_id.to_owned())) {
            return match r.state {
                _ if r.held != units => Err(BudgetError::IdReused),
                RequestState::Held => Ok(vec![]),
                RequestState::Unknown | RequestState::Settled => Err(BudgetError::RequestUsed),
            };
        }
        match a.state {
            AllowanceState::Open => {}
            AllowanceState::CostUnknown => return Err(BudgetError::CostUnknown),
            AllowanceState::Settled => return Err(BudgetError::Closed),
        }
        if units == 0 || self.remainder(holder).is_none_or(|left| units > left) {
            return Err(BudgetError::Exceeded);
        }
        self.commit(vec![BudgetRow::Request(BudgetRequest {
            holder: holder.to_owned(),
            request_id: request_id.to_owned(),
            held: units,
            charged: 0,
            state: RequestState::Held,
        })])
    }

    /// Books what a request really used and frees the rest of its hold. Repeating the same
    /// event changes nothing.
    pub fn settle_request(&mut self, holder: &str, request_id: &str, usage_seq: u64, units: u64) -> R {
        let event =
            UsageRecord { holder: holder.to_owned(), usage_seq, request_id: request_id.to_owned(), units };
        if let Some(seen) = self.usage.get(&(holder.to_owned(), usage_seq)) {
            return if *seen == event { Ok(vec![]) } else { Err(BudgetError::IdReused) };
        }
        let mut rows = self.charge_request(holder, request_id, units)?;
        rows.push(BudgetRow::Usage(event));
        self.commit(rows)
    }

    fn charge_request(&self, holder: &str, request_id: &str, units: u64) -> R {
        let mut r = self
            .requests
            .get(&(holder.to_owned(), request_id.to_owned()))
            .cloned()
            .ok_or(BudgetError::NotFound)?;
        let mut a = self.allowances.get(holder).cloned().ok_or(BudgetError::NotFound)?;
        if r.state == RequestState::Settled || a.state == AllowanceState::Settled {
            return Err(BudgetError::RequestUsed);
        }
        if units > r.held {
            return Err(BudgetError::Overflow);
        }
        a.used = a.used.checked_add(units).filter(|u| *u <= a.granted).ok_or(BudgetError::Overflow)?;
        r.charged = units;
        r.state = RequestState::Settled;
        Ok(vec![BudgetRow::Request(r), BudgetRow::Allowance(a)])
    }

    /// Atomically persists an overrun record and freezes the allowance to `CostUnknown` so no
    /// subsequent holds can succeed until authoritative reconciliation.
    pub fn freeze_overrun(&mut self, holder: &str, request_id: &str, usage_seq: u64, units: u64) -> R {
        let mut a = self.allowances.get(holder).cloned().ok_or(BudgetError::NotFound)?;
        if a.state == AllowanceState::Settled {
            return Err(BudgetError::Closed);
        }
        let mut rows: Vec<BudgetRow> = self
            .requests_of(holder)
            .filter(|r| r.state == RequestState::Held)
            .map(|r| BudgetRow::Request(BudgetRequest { state: RequestState::Unknown, ..r.clone() }))
            .collect();
        if !request_id.is_empty()
            && usage_seq > 0
            && !self.usage.contains_key(&(holder.to_owned(), usage_seq))
        {
            rows.push(BudgetRow::Usage(UsageRecord {
                holder: holder.to_owned(),
                usage_seq,
                request_id: request_id.to_owned(),
                units,
            }));
        }
        a.overrun_detected = true;
        a.overrun_units = a.overrun_units.saturating_add(units);
        a.state = AllowanceState::CostUnknown;
        rows.push(BudgetRow::Allowance(a));
        self.commit(rows)
    }

    /// Locks a share whose cost cannot be established.
    pub fn lock(&mut self, holder: &str) -> R {
        let mut a = self.allowances.get(holder).cloned().ok_or(BudgetError::NotFound)?;
        if a.state != AllowanceState::Open {
            return Ok(vec![]);
        }
        let mut rows: Vec<_> = self
            .requests_of(holder)
            .filter(|r| r.state == RequestState::Held)
            .map(|r| BudgetRow::Request(BudgetRequest { state: RequestState::Unknown, ..r.clone() }))
            .collect();
        a.state = AllowanceState::CostUnknown;
        rows.push(BudgetRow::Allowance(a));
        self.commit(rows)
    }

    /// Ends a share. Without a credible total for all of it, the share stays locked.
    /// An already-locked `CostUnknown` share is NEVER released by a final report — only by
    /// authoritative cost reconciliation.
    pub fn close(&mut self, holder: &str, total: Option<u64>) -> R {
        let a = self.allowances.get(holder).ok_or(BudgetError::NotFound)?;
        if a.state == AllowanceState::Settled || a.state == AllowanceState::CostUnknown {
            return Ok(vec![]);
        }
        let settled = self.outstanding(holder) == Some(0);
        match total.map(|t| t.max(a.used)) {
            Some(t) if settled && t <= a.granted => self.finish(holder, t),
            Some(t) if t > a.granted => self.freeze_overrun(holder, "", 0, t),
            _ => self.lock(holder),
        }
    }

    fn finish(&mut self, holder: &str, used: u64) -> R {
        let mut a = self.allowances.get(holder).cloned().ok_or(BudgetError::NotFound)?;
        let mut p = self.parents.get(&a.parent).cloned().ok_or(BudgetError::NotFound)?;
        if used > a.granted {
            return Err(BudgetError::Overflow);
        }
        p.reserved = p.reserved.checked_sub(a.granted).ok_or(BudgetError::Overflow)?;
        p.spent = p.spent.checked_add(used).ok_or(BudgetError::Overflow)?;
        a.used = used;
        a.remainder_resolved = true;
        a.state = AllowanceState::Settled;
        self.commit(vec![BudgetRow::Parent(p), BudgetRow::Allowance(a)])
    }

    /// Settles one unknown request with evidence.
    pub fn resolve_request(&mut self, holder: &str, request_id: &str, units: u64) -> R {
        let rows = self.charge_request(holder, request_id, units)?;
        let mut rows = self.commit(rows)?;
        rows.extend(self.finish_if_resolved(holder)?);
        Ok(rows)
    }

    /// Settles the part of a locked share that no request explains.
    pub fn resolve_remainder(&mut self, holder: &str, units: u64) -> R {
        let mut a = self.allowances.get(holder).cloned().ok_or(BudgetError::NotFound)?;
        if a.state != AllowanceState::CostUnknown || a.remainder_resolved {
            return Err(BudgetError::Closed);
        }
        if self.remainder(holder).is_none_or(|left| units > left) {
            return Err(BudgetError::Overflow);
        }
        a.used = a.used.checked_add(units).ok_or(BudgetError::Overflow)?;
        a.remainder_resolved = true;
        let mut rows = self.commit(vec![BudgetRow::Allowance(a)])?;
        rows.extend(self.finish_if_resolved(holder)?);
        Ok(rows)
    }

    fn finish_if_resolved(&mut self, holder: &str) -> R {
        let a = self.allowances.get(holder).ok_or(BudgetError::NotFound)?;
        let done = a.state == AllowanceState::CostUnknown
            && a.remainder_resolved
            && self.outstanding(holder) == Some(0);
        let used = a.used;
        if done { self.finish(holder, used) } else { Ok(vec![]) }
    }

    /// After a restore: an open share only means the backup had not heard back yet.
    pub fn freeze_open(&mut self) -> R {
        let open: Vec<String> = self
            .allowances
            .values()
            .filter(|a| a.state != AllowanceState::Settled && !a.remainder_resolved)
            .map(|a| a.holder.clone())
            .collect();
        let mut rows = vec![];
        for h in open {
            let left = self.remainder(&h).ok_or(BudgetError::Overflow)?;
            rows.extend(self.lock(&h)?);
            if left == 0 {
                rows.extend(self.resolve_remainder(&h, 0)?);
            }
        }
        Ok(rows)
    }

    pub fn unsettled(&self) -> impl Iterator<Item = &SubAllowance> {
        self.allowances.values().filter(|a| a.state != AllowanceState::Settled)
    }

    pub fn cost_unknown(&self, task: &str) -> bool {
        self.allowances.values().any(|a| {
            a.task == task
                && (a.state == AllowanceState::CostUnknown
                    || (a.overrun_detected && a.state != AllowanceState::Settled))
        })
    }

    /// P0 #5: True if ANY allowance under `parent` (task attempt, NodeVerify, BuildCandidate,
    /// IntegrateGraph, or prior assignment) is `CostUnknown` or has an unresolved overrun.
    pub fn parent_has_cost_unknown(&self, parent: &str) -> bool {
        !parent.is_empty()
            && self.allowances.values().any(|a| {
                a.parent == parent
                    && (a.state == AllowanceState::CostUnknown
                        || (a.overrun_detected && a.state != AllowanceState::Settled))
            })
    }

    /// True if one specific holder's allowance (attempt or job assignment) is `CostUnknown` or
    /// has an unresolved overrun.
    pub fn holder_cost_unknown(&self, holder: &str) -> bool {
        self.allowances.get(holder).is_some_and(|a| {
            a.state == AllowanceState::CostUnknown
                || (a.overrun_detected && a.state != AllowanceState::Settled)
        })
    }

    /// Units a task used or still has locked, over all of its attempts.
    pub fn committed_for(&self, task: &str) -> u64 {
        self.allowances
            .values()
            .filter(|a| a.task == task)
            .map(|a| if a.state == AllowanceState::Settled { a.used } else { a.granted })
            .fold(0, u64::saturating_add)
    }

    /// Nothing appears or disappears: every unit is free, held by one share, or spent once.
    pub fn conserved(&self) -> bool {
        self.parents.values().all(|p| {
            let mine = || self.allowances.values().filter(|a| a.parent == p.id);
            let reserved = mine()
                .filter(|a| a.state != AllowanceState::Settled)
                .try_fold(0u64, |s, a| s.checked_add(a.granted));
            let spent = mine()
                .filter(|a| a.state == AllowanceState::Settled)
                .try_fold(0u64, |s, a| s.checked_add(a.used));
            reserved == Some(p.reserved)
                && spent == Some(p.spent)
                && p.spent.checked_add(p.reserved).is_some_and(|c| c <= p.total)
        }) && self.allowances.keys().all(|h| self.remainder(h).is_some())
    }
}
