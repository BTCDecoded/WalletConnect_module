//! The watch registry: script hashes some session has subscribed to.
//!
//! It does three jobs. It tells the sync loop and the mempool tracker which script hashes
//! changed (an output that pays a watched script, an input that spends an outpoint a watched
//! script owns); it holds the cached resolved state of watched scripts only; and it keeps the
//! outpoint -> script map that makes spend detection possible. Nothing here is persisted.
//!
//! Locks: the registry has one short-lived mutex and never calls out while holding it. When the
//! mempool lock is also needed it is taken first (mempool, then registry), never the other way.

use crate::chain::ScriptState;
use blvm_protocol::Hash;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

/// Resolved states kept at once. Evicting one costs a recompute, never a missed change: the
/// outpoint map is kept apart from it. Known limitation: one connection may subscribe to up to
/// 20 000 scripts, so a wallet above this cap recomputes the evicted ones on every read.
pub const STATE_CAP: usize = 2048;

type Outpoint = (Hash, u32);

#[derive(Default)]
struct Inner {
    refs: HashMap<Hash, usize>,
    /// Unspent confirmed outpoints of each watched script, from its last resolved state.
    confirmed: HashMap<Outpoint, Hash>,
    confirmed_of: HashMap<Hash, Vec<Outpoint>>,
    /// Outputs of tracked mempool transactions that pay a watched script.
    mempool: HashMap<Outpoint, Hash>,
    mempool_of: HashMap<Hash, HashSet<Outpoint>>,
    /// Watched scripts with no successful `record` since they were watched or last invalidated:
    /// their outpoints are not (fully) known, so `affected` reports them on every change until
    /// a resolve is recorded. A change reported this way makes the session resolve them again.
    pending: HashSet<Hash>,
    states: HashMap<Hash, Arc<ScriptState>>,
    order: VecDeque<Hash>,
    /// Bumped whenever cached states are invalidated: a computation that began before the bump
    /// must not be stored.
    generation: u64,
}

#[derive(Default)]
pub struct Watch {
    inner: Mutex<Inner>,
}

impl Inner {
    fn drop_state(&mut self, script: &Hash) {
        if self.states.remove(script).is_some() {
            self.order.retain(|h| h != script);
        }
    }
}

impl Watch {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// One more subscriber of `script`.
    pub fn watch(&self, script: &Hash) {
        let mut inner = self.lock();
        let count = inner.refs.entry(*script).or_insert(0);
        *count += 1;
        if *count == 1 {
            inner.pending.insert(*script);
        }
    }

    /// One subscriber less; the last one takes the script's state and outpoints with it.
    pub fn unwatch(&self, script: &Hash) {
        let mut inner = self.lock();
        let Some(count) = inner.refs.get_mut(script) else {
            return;
        };
        *count -= 1;
        if *count > 0 {
            return;
        }
        inner.refs.remove(script);
        inner.pending.remove(script);
        inner.drop_state(script);
        for op in inner.confirmed_of.remove(script).unwrap_or_default() {
            inner.confirmed.remove(&op);
        }
        for op in inner.mempool_of.remove(script).unwrap_or_default() {
            inner.mempool.remove(&op);
        }
    }

    pub fn is_watched(&self, script: &Hash) -> bool {
        self.lock().refs.contains_key(script)
    }

    pub fn is_empty(&self) -> bool {
        self.lock().refs.is_empty()
    }

    pub fn all(&self) -> Vec<Hash> {
        let mut out: Vec<Hash> = self.lock().refs.keys().copied().collect();
        out.sort_unstable();
        out
    }

    /// The watched scripts among `scripts`, plus the owners of the watched outpoints in `spent`
    /// (confirmed and mempool), plus every pending script (one whose outpoints are not known
    /// yet, so a spend of its coins cannot be matched), without duplicates.
    pub fn affected<'a>(
        &self,
        scripts: impl IntoIterator<Item = &'a Hash>,
        spent: impl IntoIterator<Item = &'a (Hash, u32)>,
    ) -> Vec<Hash> {
        let inner = self.lock();
        if inner.refs.is_empty() {
            return Vec::new();
        }
        let mut out: HashSet<Hash> = inner.pending.clone();
        for script in scripts {
            if inner.refs.contains_key(script) {
                out.insert(*script);
            }
        }
        for op in spent {
            if let Some(owner) = inner.confirmed.get(op).or_else(|| inner.mempool.get(op)) {
                out.insert(*owner);
            }
        }
        let mut out: Vec<Hash> = out.into_iter().collect();
        out.sort_unstable();
        out
    }

    pub fn generation(&self) -> u64 {
        self.lock().generation
    }

    pub fn cached(&self, script: &Hash) -> Option<Arc<ScriptState>> {
        self.lock().states.get(script).cloned()
    }

    /// Keep a resolved state, if the script is watched and nothing was invalidated since
    /// `generation` was read. Its unspent confirmed outpoints replace the script's old ones and
    /// the script is no longer pending. A refused state (stale generation) is not kept and the
    /// script stays pending, but its unspent outpoints are still added to the outpoint map:
    /// extra entries only cause extra notifications, missing ones lose spends.
    pub fn record(&self, script: &Hash, generation: u64, state: Arc<ScriptState>) -> bool {
        let mut inner = self.lock();
        if !inner.refs.contains_key(script) {
            return false;
        }
        let outpoints: Vec<Outpoint> = state.unspent_outpoints();
        if inner.generation != generation {
            for op in outpoints {
                if inner.confirmed.insert(op, *script) != Some(*script) {
                    inner.confirmed_of.entry(*script).or_default().push(op);
                }
            }
            return false;
        }
        for op in inner.confirmed_of.remove(script).unwrap_or_default() {
            inner.confirmed.remove(&op);
        }
        for op in &outpoints {
            inner.confirmed.insert(*op, *script);
        }
        inner.confirmed_of.insert(*script, outpoints);
        inner.pending.remove(script);
        inner.drop_state(script);
        inner.states.insert(*script, state);
        inner.order.push_back(*script);
        while inner.order.len() > STATE_CAP {
            if let Some(old) = inner.order.pop_front() {
                inner.states.remove(&old);
            }
        }
        true
    }

    /// Drop the cached state of these scripts (a block touched them). A watched one is pending
    /// from here until it is resolved again: its outpoint list is out of date.
    pub fn invalidate(&self, scripts: &[Hash]) {
        let mut inner = self.lock();
        inner.generation += 1;
        for script in scripts {
            inner.drop_state(script);
            if inner.refs.contains_key(script) {
                inner.pending.insert(*script);
            }
        }
    }

    /// Drop every cached state (a reorganisation).
    pub fn invalidate_all(&self) {
        let mut inner = self.lock();
        inner.generation += 1;
        inner.states.clear();
        inner.order.clear();
        let watched: Vec<Hash> = inner.refs.keys().copied().collect();
        inner.pending.extend(watched);
    }

    /// A tracked mempool transaction pays `script` at `outpoint`: remember it if watched.
    pub fn add_mempool_output(&self, script: &Hash, outpoint: Outpoint) {
        let mut inner = self.lock();
        if inner.refs.contains_key(script) {
            inner.mempool.insert(outpoint, *script);
            inner.mempool_of.entry(*script).or_default().insert(outpoint);
        }
    }

    /// A mempool output is gone (its transaction left the mempool).
    pub fn remove_mempool_output(&self, outpoint: &Outpoint) {
        let mut inner = self.lock();
        if let Some(script) = inner.mempool.remove(outpoint) {
            if let Some(set) = inner.mempool_of.get_mut(&script) {
                set.remove(outpoint);
            }
        }
    }

    /// Forget every mempool outpoint (the mempool was reset).
    pub fn clear_mempool_outputs(&self) {
        let mut inner = self.lock();
        inner.mempool.clear();
        inner.mempool_of.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_with(outpoint: Outpoint) -> Arc<ScriptState> {
        Arc::new(ScriptState::with_unspent(vec![outpoint]))
    }

    #[test]
    fn counts_subscribers_and_cleans_up_with_the_last_one() {
        let w = Watch::default();
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert!(w.is_empty());
        w.watch(&a);
        w.watch(&a);
        w.watch(&b);
        assert_eq!(w.all().len(), 2);
        let op = ([9u8; 32], 1);
        assert!(w.record(&a, w.generation(), state_with(op)));
        assert!(w.record(&b, w.generation(), Arc::new(ScriptState::default())));
        w.add_mempool_output(&a, ([8u8; 32], 0));
        assert_eq!(w.affected([&[7u8; 32]], [&op, &([8u8; 32], 0)]), vec![a]);
        w.unwatch(&a);
        assert!(w.is_watched(&a) && w.cached(&a).is_some(), "one subscriber is left");
        w.unwatch(&a);
        assert!(!w.is_watched(&a) && w.cached(&a).is_none());
        assert!(w.affected([&a], [&op, &([8u8; 32], 0)]).is_empty(), "outpoints went with it");
        w.unwatch(&a);
        assert!(w.is_watched(&b), "an extra unwatch does nothing");
    }

    #[test]
    fn only_unwatched_scripts_are_never_cached_and_stale_computations_are_refused() {
        let w = Watch::default();
        let a = [1u8; 32];
        let state = state_with(([9u8; 32], 0));
        assert!(!w.record(&a, w.generation(), state.clone()), "not watched");
        w.watch(&a);
        let before = w.generation();
        w.invalidate(&[[5u8; 32]]);
        assert!(!w.record(&a, before, state.clone()), "an invalidation happened meanwhile");
        assert!(w.record(&a, w.generation(), state));
        assert!(w.cached(&a).is_some());
        w.invalidate(&[a]);
        assert!(w.cached(&a).is_none());
        // The outpoint is still known after the state was dropped: a spend is still seen.
        assert_eq!(w.affected(std::iter::empty(), [&([9u8; 32], 0)]), vec![a]);
    }

    #[test]
    fn the_state_cache_has_a_cap_but_keeps_the_outpoints() {
        let w = Watch::default();
        for n in 0..(STATE_CAP as u32 + 5) {
            let mut script = [0u8; 32];
            script[..4].copy_from_slice(&n.to_be_bytes());
            w.watch(&script);
            let mut op = [1u8; 32];
            op[..4].copy_from_slice(&n.to_be_bytes());
            assert!(w.record(&script, w.generation(), state_with((op, 0))));
        }
        let first = [0u8; 32];
        assert!(w.cached(&first).is_none(), "the oldest state was evicted");
        let mut op = [1u8; 32];
        op[..4].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(w.affected(std::iter::empty(), [&(op, 0)]), vec![first]);
    }

    #[test]
    fn a_pending_script_is_always_reported_until_a_resolve_is_recorded() {
        let w = Watch::default();
        let (a, b) = ([1u8; 32], [2u8; 32]);
        w.watch(&a);
        w.watch(&b);
        // Nothing is known about either: every change names both.
        assert_eq!(w.affected(std::iter::empty(), std::iter::empty()), vec![a, b]);
        assert!(w.record(&a, w.generation(), state_with(([9u8; 32], 0))));
        assert_eq!(w.affected(std::iter::empty(), std::iter::empty()), vec![b]);
        // A refused record leaves the script pending but keeps its outpoints.
        let before = w.generation();
        w.invalidate(&[]);
        assert!(!w.record(&b, before, state_with(([8u8; 32], 3))));
        assert_eq!(w.affected(std::iter::empty(), [&([8u8; 32], 3)]), vec![b]);
        assert_eq!(w.affected(std::iter::empty(), std::iter::empty()), vec![b], "still pending");
        w.unwatch(&b);
        assert!(w.affected(std::iter::empty(), [&([8u8; 32], 3)]).is_empty(), "merged outpoints go with it");
        assert!(w.affected(std::iter::empty(), std::iter::empty()).is_empty());
        // An invalidated watched script is pending again until it is recorded.
        w.invalidate(&[a]);
        assert_eq!(w.affected(std::iter::empty(), std::iter::empty()), vec![a]);
        assert!(w.record(&a, w.generation(), state_with(([9u8; 32], 0))));
        w.invalidate_all();
        assert_eq!(w.affected(std::iter::empty(), std::iter::empty()), vec![a]);
    }
}
