use super::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
};

/// In-memory replica: reference model for the SQLite store and for UI previews.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MemReplica {
    pub feeds: BTreeMap<String, FeedPos>,
    pub blocks: BTreeMap<(String, u64), BlockRow>,
    pub coverage: BTreeMap<String, Coverage>,
    pub items: BTreeMap<(String, String), v1::Event>,
    pub stash: BTreeMap<(String, u64), v1::Event>,
    pub drafts: BTreeMap<String, String>,
    pub draft_versions: BTreeMap<String, u64>,
    pub intents: BTreeMap<String, Intent>,
    /// Session by command id.
    pub superseded: BTreeMap<String, String>,
    pub home: Option<(String, u64)>,
    pub features: BTreeSet<String>,
    pub next_order: u64,
}

impl ReplicaTx for MemReplica {
    type Error = Infallible;

    fn pos(&self, feed: &str) -> Result<Option<FeedPos>, Infallible> {
        Ok(self.feeds.get(feed).cloned())
    }
    fn set_pos(&mut self, feed: &str, pos: &FeedPos) -> Result<(), Infallible> {
        self.feeds.insert(feed.to_owned(), pos.clone());
        Ok(())
    }
    fn positions(&self) -> Result<Vec<(String, FeedPos)>, Infallible> {
        Ok(self.feeds.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
    }
    fn block(&self, session: &str, ord: u64) -> Result<Option<BlockRow>, Infallible> {
        Ok(self.blocks.get(&(session.to_owned(), ord)).cloned())
    }
    fn has_block(&self, session: &str, block_id: &str) -> Result<bool, Infallible> {
        Ok(self.blocks.values().any(|b| b.session == session && b.block_id == block_id && b.present))
    }
    fn put_block(&mut self, row: &BlockRow) -> Result<(), Infallible> {
        self.blocks.insert((row.session.clone(), row.ord), row.clone());
        Ok(())
    }
    fn coverage(&self, session: &str) -> Result<Coverage, Infallible> {
        Ok(self.coverage.get(session).cloned().unwrap_or_default())
    }
    fn set_coverage(&mut self, session: &str, c: &Coverage) -> Result<(), Infallible> {
        self.coverage.insert(session.to_owned(), c.clone());
        Ok(())
    }
    fn item(&self, feed: &str, key: &str) -> Result<Option<v1::Event>, Infallible> {
        Ok(self.items.get(&(feed.to_owned(), key.to_owned())).cloned())
    }
    fn feed_items(&self, feed: &str) -> Result<Vec<(String, v1::Event)>, Infallible> {
        Ok(self
            .items
            .iter()
            .filter(|((f, _), _)| f == feed)
            .map(|((_, k), e)| (k.clone(), e.clone()))
            .collect())
    }
    fn put_item(&mut self, feed: &str, key: &str, event: &v1::Event) -> Result<(), Infallible> {
        let slot = self.items.entry((feed.to_owned(), key.to_owned())).or_insert_with(|| event.clone());
        if event.seq > slot.seq {
            *slot = event.clone();
        }
        Ok(())
    }
    fn stash(&mut self, event: &v1::Event) -> Result<(), Infallible> {
        self.stash.insert((event.feed.clone(), event.seq), event.clone());
        Ok(())
    }
    fn take_stashed(&mut self, feed: &str, seq: u64) -> Result<Option<v1::Event>, Infallible> {
        Ok(self.stash.remove(&(feed.to_owned(), seq)))
    }
    fn prune_stash(&mut self, feed: &str, generation: u64, applied: u64) -> Result<(), Infallible> {
        self.stash.retain(|(f, seq), e| f != feed || (*seq > applied && e.generation == generation));
        Ok(())
    }
    fn clear_projection(&mut self, feed: &str) -> Result<(), Infallible> {
        if let Some(session) = session_of(feed) {
            self.blocks.retain(|(s, _), _| *s != session);
            self.coverage.remove(&session);
        }
        self.items.retain(|(f, _), _| f != feed);
        self.stash.retain(|(f, _), _| f != feed);
        Ok(())
    }
    fn draft(&self, session: &str) -> Result<Option<String>, Infallible> {
        Ok(self.drafts.get(session).cloned())
    }
    fn draft_sessions(&self) -> Result<Vec<String>, Infallible> {
        Ok(self.drafts.keys().cloned().collect())
    }
    fn set_draft(&mut self, session: &str, text: Option<&str>) -> Result<(), Infallible> {
        let old = match text {
            Some(t) => self.drafts.insert(session.to_owned(), t.to_owned()),
            None => self.drafts.remove(session),
        };
        if text.is_some() || old.is_some() {
            *self.draft_versions.entry(session.to_owned()).or_default() += 1;
        }
        Ok(())
    }
    fn draft_version(&self, session: &str) -> Result<u64, Infallible> {
        Ok(self.draft_versions.get(session).copied().unwrap_or_default())
    }
    fn intent(&self, command_id: &str) -> Result<Option<Intent>, Infallible> {
        Ok(self.intents.get(command_id).cloned())
    }
    fn put_intent(&mut self, intent: &Intent) -> Result<(), Infallible> {
        let mut i = intent.clone();
        if i.order == 0 {
            self.next_order += 1;
            i.order = self.next_order;
        }
        self.intents.insert(i.command_id.clone(), i);
        Ok(())
    }
    fn delete_intent(&mut self, command_id: &str) -> Result<(), Infallible> {
        self.intents.remove(command_id);
        Ok(())
    }
    fn intents(&self, states: &[IntentState]) -> Result<Vec<Intent>, Infallible> {
        let mut v: Vec<_> = self.intents.values().filter(|i| states.contains(&i.state)).cloned().collect();
        v.sort_by_key(|i| i.order);
        Ok(v)
    }
    fn intents_of_task(&self, task: &str) -> Result<Vec<Intent>, Infallible> {
        let mut v: Vec<_> = self.intents.values().filter(|i| i.task == task).cloned().collect();
        v.sort_by_key(|i| i.order);
        Ok(v)
    }
    fn superseded(&self, command_id: &str) -> Result<bool, Infallible> {
        Ok(self.superseded.contains_key(command_id))
    }
    fn set_superseded(&mut self, command_id: &str, session: &str) -> Result<(), Infallible> {
        self.superseded.entry(command_id.to_owned()).or_insert_with(|| session.to_owned());
        Ok(())
    }
    fn home(&self) -> Result<Option<(String, u64)>, Infallible> {
        Ok(self.home.clone())
    }
    fn set_home(&mut self, home_id: &str, epoch: u64) -> Result<(), Infallible> {
        self.home = Some((home_id.to_owned(), epoch));
        Ok(())
    }
    fn features(&self) -> Result<BTreeSet<String>, Infallible> {
        Ok(self.features.clone())
    }
    fn set_features(&mut self, features: &BTreeSet<String>) -> Result<(), Infallible> {
        self.features = features.clone();
        Ok(())
    }
}
