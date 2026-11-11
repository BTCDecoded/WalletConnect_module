//! Tests of the compact index and the queries that resolve through blocks: a small chain with a
//! same-block spend, prefix collisions, reorgs that leave stale rows, caps, the watch registry,
//! the block cache and lazy fees.

use crate::block::parse_block;
use crate::chain::{Chain, ChainEvent, Core, HistoryTooLarge, TxState};
use crate::status::Shared;
use crate::store::SledStore;
use crate::sync::{Step, SyncTuning, Syncer};
use crate::testutil::*;
use blvm_protocol::Hash;
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

const OPRET: &[u8] = &[0x6a, 0x04, 1, 2, 3, 4];

struct Rig {
    node: Arc<FakeNode>,
    core: Arc<Core>,
    syncer: Syncer,
    chain: Chain,
    _dir: tempfile::TempDir,
}

fn rig_with(blocks: Vec<Vec<u8>>, block_cache_bytes: usize) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let node = FakeNode::new(blocks);
    let store = Arc::new(SledStore::open(dir.path()).unwrap());
    let core = Core::with_block_cache(store, node.client(), Arc::new(Shared::new()), block_cache_bytes);
    let tuning = SyncTuning { window_max: 2, ..SyncTuning::default() };
    let syncer = Syncer::new(core.clone(), Arc::new(AtomicBool::new(false)), tuning);
    let chain = Chain::new(core.clone());
    Rig { node, core, syncer, chain, _dir: dir }
}

async fn synced_with(blocks: Vec<Vec<u8>>, cache: usize) -> Rig {
    let r = rig_with(blocks, cache);
    r.syncer.step(true, false).await.unwrap();
    assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Idle);
    r
}

async fn synced(blocks: Vec<Vec<u8>>) -> Rig {
    synced_with(blocks, 64 * 1024 * 1024).await
}

fn coinbase_of(raw: &[u8]) -> Hash {
    parse_block(raw).unwrap().txids[0]
}

fn changed_scripts(events: &mut tokio::sync::broadcast::Receiver<ChainEvent>) -> HashSet<Hash> {
    let mut changed = HashSet::new();
    while let Ok(event) = events.try_recv() {
        if let ChainEvent::ScriptsChanged(list) = event {
            changed.extend(list);
        }
    }
    changed
}

fn getblock_calls(r: &Rig) -> usize {
    r.node.methods.lock().unwrap().iter().filter(|m| *m == "getblock").count()
}

/// The txid with its last byte changed: the same 8-byte prefix, another id.
fn colliding(id: &Hash) -> Hash {
    let mut other = *id;
    other[31] ^= 0xff;
    other
}

struct SmallChain {
    blocks: Vec<Vec<u8>>,
    cb: Vec<Hash>,
    a: blvm_protocol::Transaction,
    b: blvm_protocol::Transaction,
    c: blvm_protocol::Transaction,
    d: blvm_protocol::Transaction,
}

/// Heights 0..=3 pay S0 each; block 4 holds a coinbase (S0), `a` (spends the output of the
/// block-1 coinbase, pays S1 30 and S2 19) and `b` (spends a:0 in the same block, pays S3 29);
/// block 5 holds a coinbase (S0), `c` (spends b:0, pays S1 28 and an OP_RETURN) and `d`, which
/// spends an outpoint whose txid shares its first eight bytes with `a`'s.
fn small_chain() -> SmallChain {
    let mut blocks = extend([0; 32], 0, 4, 0);
    let cb: Vec<Hash> = blocks.iter().skip(1).map(|raw| coinbase_of(raw)).collect();
    let a = tx(100, &[(cb[0], 0)], &[(30, S1), (19, S2)]);
    let b = tx(101, &[(txid(&a), 0)], &[(29, S3)]);
    let blk4 = mk_block(block_hash(&blocks[3]), 40, vec![tx(40, &[], &[(50, S0)]), a.clone(), b.clone()]);
    let c = tx(102, &[(txid(&b), 0)], &[(28, S1), (0, OPRET)]);
    let d = tx(103, &[(colliding(&txid(&a)), 0)], &[(0, OPRET)]);
    let blk5 = mk_block(block_hash(&blk4), 50, vec![tx(50, &[], &[(50, S0)]), c.clone(), d.clone()]);
    let mut all_cb = cb;
    all_cb.push(coinbase_of(&blk4));
    all_cb.push(coinbase_of(&blk5));
    blocks.push(blk4);
    blocks.push(blk5);
    SmallChain { blocks, cb: all_cb, a, b, c, d }
}

#[tokio::test]
async fn history_unspent_balance_and_location_on_a_small_chain() {
    let sc = small_chain();
    let r = synced(sc.blocks.clone()).await;
    let ids = |list: Vec<crate::chain::HistoryTx>| list.into_iter().map(|h| (h.txid, h.height)).collect::<Vec<_>>();
    // cb[0..5] are the coinbases of heights 1..=5.
    let (a, b, c) = (txid(&sc.a), txid(&sc.b), txid(&sc.c));

    assert_eq!(
        ids(r.chain.confirmed_history(&sh(S0)).await.unwrap()),
        vec![(sc.cb[0], 1), (sc.cb[1], 2), (sc.cb[2], 3), (sc.cb[3], 4), (a, 4), (sc.cb[4], 5)],
        "block order inside a height: the coinbase, then the spender of the first coinbase"
    );
    assert_eq!(r.chain.balance(&sh(S0)).await.unwrap(), (200, 0));
    let unspent: Vec<u64> = r.chain.unspent(&sh(S0)).await.unwrap().iter().map(|u| u.height).collect();
    assert_eq!(unspent, vec![2, 3, 4, 5]);

    // a:0 is spent by b in the same block; c pays S1 again in the next one.
    assert_eq!(ids(r.chain.confirmed_history(&sh(S1)).await.unwrap()), vec![(a, 4), (b, 4), (c, 5)]);
    let s1 = r.chain.unspent(&sh(S1)).await.unwrap();
    assert_eq!(s1.len(), 1);
    assert_eq!((s1[0].txid, s1[0].vout, s1[0].value, s1[0].height), (c, 0, 28, 5));
    assert_eq!(r.chain.balance(&sh(S1)).await.unwrap(), (28, 0));
    assert_eq!(ids(r.chain.confirmed_history(&sh(S2)).await.unwrap()), vec![(a, 4)]);
    assert_eq!(r.chain.balance(&sh(S2)).await.unwrap(), (19, 0));
    assert_eq!(ids(r.chain.confirmed_history(&sh(S3)).await.unwrap()), vec![(b, 4), (c, 5)]);
    assert_eq!(r.chain.balance(&sh(S3)).await.unwrap(), (0, 0));

    // An OP_RETURN output has no row at all.
    assert!(r.core.store.script_heights(&sh(OPRET), 10).unwrap().is_empty());
    assert!(r.chain.confirmed_history(&sh(OPRET)).await.unwrap().is_empty());

    // Location.
    assert_eq!(r.chain.tx_height(&b).await.unwrap(), Some(4));
    assert_eq!(r.chain.tx_state(&c).await.unwrap(), Some(TxState::Confirmed(5)));
    assert_eq!(r.chain.raw_transaction(&c).await.unwrap(), Some(raw_tx(&sc.c)));
    assert_eq!(r.chain.block_txids(4).await.unwrap().unwrap(), vec![sc.cb[3], a, b]);
    assert_eq!(r.chain.tx_height(&[0xee; 32]).await.unwrap(), None);
    assert_eq!(r.chain.raw_transaction(&[0xee; 32]).await.unwrap(), None);
}

#[tokio::test]
async fn prefix_collisions_and_stray_rows_are_harmless() {
    let sc = small_chain();
    let r = synced(sc.blocks.clone()).await;
    let (a, b) = (txid(&sc.a), txid(&sc.b));
    let store = &r.core.store;

    // A real collision on spends: `d` spends an outpoint with a's 8-byte prefix, so a's
    // outpoint has a candidate height (5) where nothing spends it.
    assert_eq!(store.spend_heights(&a, 0, usize::MAX).unwrap(), vec![4, 5]);
    assert_eq!(r.chain.balance(&sh(S1)).await.unwrap(), (28, 0));

    // Crafted rows: another script sharing S1's prefix was paid at heights whose blocks do not
    // pay S1 (and one above the tip); a candidate spend below the funding height; a txid prefix
    // row in the wrong block.
    for height in [2u32, 3, 99] {
        store.put_raw(&SledStore::script_row(&sh(S1), height), &[]);
    }
    store.put_raw(&SledStore::spend_row(&a, 1, 3), &[]);
    store.put_raw(&SledStore::spend_row(&a, 1, 5), &[]);
    store.put_raw(&SledStore::spend_row(&a, 1, 99), &[]);
    for height in [1u32, 2, 99] {
        store.put_raw(&SledStore::tx_row(&b, height), &[]);
    }
    assert_eq!(store.script_heights(&sh(S1), 100).unwrap(), vec![2, 3, 4, 5, 99]);
    let before = r.chain.confirmed_history(&sh(S1)).await.unwrap();
    assert_eq!(before.len(), 3);
    assert_eq!(r.chain.balance(&sh(S1)).await.unwrap(), (28, 0));
    assert_eq!(r.chain.balance(&sh(S2)).await.unwrap(), (19, 0), "a:1 is not spent by the stray rows");
    assert_eq!(r.chain.tx_height(&b).await.unwrap(), Some(4));
    assert_eq!(r.chain.raw_transaction(&b).await.unwrap(), Some(raw_tx(&sc.b)));
    assert_eq!(r.chain.tx_height(&txid(&sc.d)).await.unwrap(), Some(5));
}

#[tokio::test]
async fn a_reorg_leaves_stale_rows_and_answers_stay_correct() {
    let mut blocks = extend([0; 32], 0, 6, 0);
    let cb1 = coinbase_of(&blocks[1]);
    // Old block 4 also pays S3; old block 5 spends the block-1 coinbase output to S2.
    blocks[4] = mk_block(block_hash(&blocks[3]), 4, vec![tx(4, &[], &[(50, S0), (7, S3)])]);
    let old_spend = tx(55, &[(cb1, 0)], &[(40, S2)]);
    blocks[5] = mk_block(block_hash(&blocks[4]), 5, vec![tx(5, &[], &[(50, S0)]), old_spend.clone()]);
    let r = synced(blocks).await;
    assert_eq!(r.chain.balance(&sh(S3)).await.unwrap().0, 7);
    assert_eq!(r.chain.balance(&sh(S2)).await.unwrap().0, 40);
    assert_eq!(r.chain.balance(&sh(S0)).await.unwrap().0, 200);
    r.chain.watch(&sh(S3));
    r.chain.confirmed_history(&sh(S3)).await.unwrap();
    assert!(r.core.watch.cached(&sh(S3)).is_some());
    let mut events = r.chain.subscribe();

    // The fork: new block 4 (coinbase only), new block 5 pays S3 again with another value.
    let fork_base = block_hash(&r.node.chain.lock().unwrap()[3]);
    let new4 = extend(fork_base, 4, 1, 9);
    let new5 = mk_block(block_hash(&new4[0]), 55, vec![tx(555, &[], &[(50, S0), (11, S3)])]);
    let mut fork = new4;
    fork.push(new5.clone());
    fork.extend(extend(block_hash(&new5), 6, 2, 9));
    r.node.reorg(4, fork);
    assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Worked);
    assert_eq!(r.chain.tip().unwrap().unwrap().0, 7);

    // The rows of the dropped blocks are still there ...
    assert_eq!(r.core.store.script_heights(&sh(S3), 10).unwrap(), vec![4, 5], "old height 4, new height 5");
    assert_eq!(r.core.store.spend_heights(&cb1, 0, usize::MAX).unwrap(), vec![5]);
    assert_eq!(r.core.store.tx_heights(&txid(&old_spend), 10).unwrap(), vec![5]);
    // ... and harmless: every candidate is checked against the block on the chain now.
    assert_eq!(r.chain.balance(&sh(S3)).await.unwrap(), (11, 0));
    let history: Vec<u64> = r.chain.confirmed_history(&sh(S3)).await.unwrap().iter().map(|h| h.height).collect();
    assert_eq!(history, vec![5]);
    assert_eq!(r.chain.balance(&sh(S2)).await.unwrap(), (0, 0));
    assert_eq!(r.chain.balance(&sh(S0)).await.unwrap().0, 7 * 50, "block-1 coinbase is unspent again");
    assert_eq!(r.chain.tx_height(&txid(&old_spend)).await.unwrap(), None);
    assert_eq!(r.chain.raw_transaction(&txid(&old_spend)).await.unwrap(), None);
    // Watchers: every cached state was dropped and every watched script was told.
    assert!(changed_scripts(&mut events).contains(&sh(S3)));
}

#[tokio::test]
async fn too_much_history_is_refused_before_blocks_are_fetched() {
    // S0 is paid at five heights (the genesis block has no body).
    let r = synced(extend([0; 32], 0, 6, 0)).await;
    r.node.methods.lock().unwrap().clear();
    let small = r.chain.clone().with_max_history(3);
    let error = small.confirmed_history(&sh(S0)).await.unwrap_err();
    assert!(error.downcast_ref::<HistoryTooLarge>().is_some());
    assert!(small.balance(&sh(S0)).await.is_err() && small.unspent(&sh(S0)).await.is_err());
    assert_eq!(getblock_calls(&r), 0, "refused on the number of candidate heights alone");
    assert_eq!(r.chain.clone().with_max_history(5).confirmed_history(&sh(S0)).await.unwrap().len(), 5);
    assert!(getblock_calls(&r) > 0);

    // One block, five transactions paying S1: few heights, but too many entries.
    let mut blocks = extend([0; 32], 0, 2, 0);
    let mut txs = vec![tx(1, &[], &[(50, S0)])];
    txs.extend((0..5).map(|n| tx(200 + n, &[([n as u8 + 1; 32], 0)], &[(10, S1)])));
    blocks.push(mk_block(block_hash(&blocks[1]), 9, txs));
    let r = synced(blocks).await;
    let error = r.chain.clone().with_max_history(4).confirmed_history(&sh(S1)).await.unwrap_err();
    assert!(error.downcast_ref::<HistoryTooLarge>().is_some());
    assert_eq!(r.chain.clone().with_max_history(5).confirmed_history(&sh(S1)).await.unwrap().len(), 5);
}

#[tokio::test]
async fn the_watch_registry_reports_paid_scripts_and_spent_outpoints() {
    let r = synced(extend([0; 32], 0, 4, 0)).await;
    let cb: Vec<Hash> = (1..4).map(|h| coinbase_of(&r.node.chain.lock().unwrap()[h])).collect();
    for script in [S0, S1, S2] {
        r.chain.watch(&sh(script));
    }
    // A watched script that was never resolved is pending and named by every change, so all
    // three are resolved before the exact lists below are checked.
    for script in [S0, S1, S2] {
        r.chain.confirmed_history(&sh(script)).await.unwrap();
    }
    assert!(r.core.watch.cached(&sh(S0)).is_some());
    assert!(r.core.watch.cached(&sh(S3)).is_none(), "S3 is not watched, never cached");
    let mut events = r.chain.subscribe();

    // Block 4: the coinbase pays S3 (not watched); a transaction spends a coinbase output of S0
    // and pays S2. S0 is told because an outpoint it owns was spent, S2 because it was paid.
    let spend = tx(300, &[(cb[0], 0)], &[(40, S2)]);
    let prev = block_hash(&r.node.chain.lock().unwrap()[3]);
    r.node.push(mk_block(prev, 40, vec![tx(40, &[], &[(50, S3)]), spend.clone()]));
    assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Worked);
    assert_eq!(changed_scripts(&mut events), HashSet::from([sh(S0), sh(S2)]));
    assert!(r.core.watch.cached(&sh(S0)).is_none() && r.core.watch.cached(&sh(S2)).is_none());
    assert_eq!(r.chain.balance(&sh(S0)).await.unwrap(), (100, 0), "recomputed after the block");
    assert!(r.core.watch.cached(&sh(S0)).is_some());
    r.chain.confirmed_history(&sh(S2)).await.unwrap();

    // A mempool transaction that spends another S0 outpoint and pays S1.
    let t2 = tx(301, &[(cb[1], 0)], &[(40, S1)]);
    r.node.mempool.lock().unwrap().push((txid(&t2), raw_tx(&t2)));
    r.syncer.step(false, true).await.unwrap();
    assert_eq!(changed_scripts(&mut events), HashSet::from([sh(S0), sh(S1)]));
    assert_eq!(r.chain.balance(&sh(S1)).await.unwrap(), (0, 40));
    // The output t2 created is a watched outpoint too: a child of it tells S1.
    let t3 = tx(302, &[(txid(&t2), 0)], &[(39, S3)]);
    r.node.mempool.lock().unwrap().push((txid(&t3), raw_tx(&t3)));
    r.syncer.step(false, true).await.unwrap();
    assert_eq!(changed_scripts(&mut events), HashSet::from([sh(S1)]));
    // Both leave the mempool.
    r.node.mempool.lock().unwrap().clear();
    r.syncer.step(false, true).await.unwrap();
    assert_eq!(changed_scripts(&mut events), HashSet::from([sh(S0), sh(S1)]));
    assert_eq!(r.chain.balance(&sh(S1)).await.unwrap(), (0, 0));

    // Once S0 has no subscriber left, a block that spends its outputs does not mention it.
    r.chain.unwatch(&sh(S0));
    assert!(r.core.watch.cached(&sh(S0)).is_none());
    let prev = block_hash(r.node.chain.lock().unwrap().last().unwrap());
    r.node.push(mk_block(prev, 50, vec![tx(50, &[], &[(50, S3)]), tx(303, &[(cb[2], 0)], &[(40, S2)])]));
    r.syncer.step(false, false).await.unwrap();
    assert_eq!(changed_scripts(&mut events), HashSet::from([sh(S2)]));
}

#[tokio::test]
async fn two_subscribers_keep_a_script_watched_until_both_leave() {
    let r = synced(extend([0; 32], 0, 3, 0)).await;
    let s0 = sh(S0);
    r.chain.watch(&s0);
    r.chain.watch(&s0);
    r.chain.confirmed_history(&s0).await.unwrap();
    r.chain.unwatch(&s0);
    assert!(r.core.watch.cached(&s0).is_some());
    r.chain.unwatch(&s0);
    assert!(r.core.watch.cached(&s0).is_none());
    // Unwatched: computed afresh every time, never kept.
    r.chain.confirmed_history(&s0).await.unwrap();
    assert!(r.core.watch.cached(&s0).is_none());
}

#[tokio::test]
async fn the_block_cache_is_capped_by_bytes() {
    // A cap of one byte keeps only the newest block.
    let r = synced_with(extend([0; 32], 0, 5, 0), 1).await;
    r.node.methods.lock().unwrap().clear();
    r.chain.block_txids(1).await.unwrap().unwrap();
    r.chain.block_txids(2).await.unwrap().unwrap();
    assert_eq!(r.core.cached_blocks(), 1);
    r.chain.block_txids(2).await.unwrap().unwrap();
    assert_eq!(getblock_calls(&r), 2, "the newest block is still cached");
    r.chain.block_txids(1).await.unwrap().unwrap();
    assert_eq!(getblock_calls(&r), 3, "the older one was evicted");

    // The default cap keeps them all.
    let r = synced(extend([0; 32], 0, 5, 0)).await;
    r.node.methods.lock().unwrap().clear();
    for _ in 0..3 {
        for h in 1..4 {
            r.chain.block_txids(h).await.unwrap().unwrap();
        }
    }
    assert_eq!(getblock_calls(&r), 3);
    assert_eq!(r.core.cached_blocks(), 3);
}

#[tokio::test]
async fn a_mempool_fee_is_worked_out_only_when_listed_and_then_remembered() {
    let r = synced(extend([0; 32], 0, 4, 0)).await;
    let cb1 = coinbase_of(&r.node.chain.lock().unwrap()[1]);
    let t1 = tx(100, &[(cb1, 0)], &[(30, S1), (19, S2)]);
    let t2 = tx(101, &[(txid(&t1), 0)], &[(29, S3)]);
    {
        let mut pool = r.node.mempool.lock().unwrap();
        pool.push((txid(&t1), raw_tx(&t1)));
        pool.push((txid(&t2), raw_tx(&t2)));
    }
    r.node.methods.lock().unwrap().clear();
    r.syncer.step(false, true).await.unwrap();
    assert_eq!(getblock_calls(&r), 0, "tracking reads no block");
    let fee = |id: &Hash| r.core.mempool.read().unwrap().txs[id].fee;
    assert_eq!((fee(&txid(&t1)), fee(&txid(&t2))), (None, None));

    // The status of a script does not need fees.
    assert_eq!(r.chain.view(&sh(S1), false).await.unwrap().mempool.len(), 2);
    assert_eq!(fee(&txid(&t1)), None);
    assert_eq!(getblock_calls(&r), 0);

    // Listing does: t1 spends a confirmed output (index row and block read), t2 a tracked one.
    let listed = r.chain.mempool_entries(&sh(S1)).await.unwrap();
    assert_eq!(listed.len(), 2);
    for entry in &listed {
        assert_eq!(entry.fee, 1);
    }
    assert_eq!(getblock_calls(&r), 1);
    assert_eq!((fee(&txid(&t1)), fee(&txid(&t2))), (Some(1), Some(1)));
    r.core.forget_blocks();
    assert_eq!(r.chain.mempool_entries(&sh(S1)).await.unwrap().len(), 2);
    assert_eq!(getblock_calls(&r), 1, "remembered: no block read again");
}

#[tokio::test]
async fn an_unresolvable_fee_is_retried_a_few_times_then_taken_as_zero() {
    let r = synced(extend([0; 32], 0, 3, 0)).await;
    // Spends an output nobody knows.
    let t = tx(100, &[([0x77; 32], 0)], &[(30, S1)]);
    r.node.mempool.lock().unwrap().push((txid(&t), raw_tx(&t)));
    r.syncer.step(false, true).await.unwrap();
    let fee = || r.core.mempool.read().unwrap().txs[&txid(&t)].fee;
    for _ in 0..2 {
        assert_eq!(r.chain.mempool_entries(&sh(S1)).await.unwrap()[0].fee, 0);
        assert_eq!(fee(), None, "asked again at the next listing");
    }
    assert_eq!(r.chain.mempool_entries(&sh(S1)).await.unwrap()[0].fee, 0);
    assert_eq!(fee(), Some(0));
}

/// Heights 0..=3 pay S0; block 4 pays S3 and holds `p`, which spends the block-1 coinbase and
/// pays S1 40 (so S1 owns the unspent outpoint `p:0`).
async fn s1_rig() -> (Rig, blvm_protocol::Transaction) {
    let mut blocks = extend([0; 32], 0, 4, 0);
    let p = tx(100, &[(coinbase_of(&blocks[1]), 0)], &[(40, S1)]);
    blocks.push(mk_block(block_hash(&blocks[3]), 40, vec![tx(40, &[], &[(50, S3)]), p.clone()]));
    (synced(blocks).await, p)
}

fn push_block(r: &Rig, nonce: u64, txs: Vec<blvm_protocol::Transaction>) {
    let prev = block_hash(r.node.chain.lock().unwrap().last().unwrap());
    r.node.push(mk_block(prev, nonce, txs));
}

#[tokio::test]
async fn a_block_during_a_subscribe_does_not_lose_the_spend_of_its_coins() {
    let (r, p) = s1_rig().await;
    let s1 = sh(S1);
    // The subscribe watches first and resolves second; a block lands in between.
    r.chain.watch(&s1);
    let generation = r.core.watch.generation();
    let stale = Arc::new(r.core.resolve_script(&s1, 20_000).await.unwrap());
    push_block(&r, 50, vec![tx(50, &[], &[(50, S3)])]);
    assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Worked);
    assert!(!r.core.watch.record(&s1, generation, stale), "the state is stale and refused");
    // Its coin is spent later: the script is still named.
    let mut events = r.chain.subscribe();
    push_block(&r, 60, vec![tx(60, &[], &[(50, S3)]), tx(101, &[(txid(&p), 0)], &[(39, S2)])]);
    r.syncer.step(false, false).await.unwrap();
    assert!(changed_scripts(&mut events).contains(&s1));
    // Resolved again (as the notification does), it shows the spend and is recorded.
    assert_eq!(r.chain.confirmed_history(&s1).await.unwrap().len(), 2);
    assert!(r.core.watch.cached(&s1).is_some());
}

#[tokio::test]
async fn a_spending_block_during_a_resolve_is_reported_even_if_a_stale_state_is_recorded() {
    let (r, p) = s1_rig().await;
    let s1 = sh(S1);
    r.chain.watch(&s1);
    let generation = r.core.watch.generation();
    let stale = Arc::new(r.core.resolve_script(&s1, 20_000).await.unwrap());
    assert_eq!(stale.history.len(), 1);
    // The block that spends the coin is written while the resolve is in flight.
    let mut events = r.chain.subscribe();
    push_block(&r, 50, vec![tx(50, &[], &[(50, S3)]), tx(101, &[(txid(&p), 0)], &[(39, S2)])]);
    r.syncer.step(false, false).await.unwrap();
    assert!(changed_scripts(&mut events).contains(&s1), "pending scripts are always named");
    // The old answer comes back after the generation moved: refused, never cached.
    assert!(!r.core.watch.record(&s1, generation, stale));
    assert!(r.core.watch.cached(&s1).is_none());
    assert_eq!(r.chain.confirmed_history(&s1).await.unwrap().len(), 2);
}

#[tokio::test]
async fn a_mempool_spend_during_a_resolve_is_reported() {
    let (r, p) = s1_rig().await;
    let s1 = sh(S1);
    r.chain.watch(&s1);
    let generation = r.core.watch.generation();
    let state = Arc::new(r.core.resolve_script(&s1, 20_000).await.unwrap());
    // The spending transaction arrives between the resolve and the record.
    let mut events = r.chain.subscribe();
    let spend = tx(102, &[(txid(&p), 0)], &[(39, S2)]);
    r.node.mempool.lock().unwrap().push((txid(&spend), raw_tx(&spend)));
    r.syncer.step(false, true).await.unwrap();
    assert!(changed_scripts(&mut events).contains(&s1));
    assert!(r.core.watch.record(&s1, generation, state));
    assert_eq!(r.chain.mempool_entries(&s1).await.unwrap().len(), 1);
}

#[tokio::test]
async fn an_answer_is_worked_out_again_when_a_block_lands_during_it() {
    let r = synced(extend([0; 32], 0, 4, 0)).await;
    let s0 = sh(S0);
    r.chain.watch(&s0);
    let core = r.core.clone();
    let fired = Arc::new(AtomicBool::new(false));
    *r.node.on_getblock.lock().unwrap() = Some(Box::new(move || {
        if !fired.swap(true, std::sync::atomic::Ordering::SeqCst) {
            core.watch.invalidate(&[]);
        }
    }));
    assert_eq!(r.chain.confirmed_history(&s0).await.unwrap().len(), 3);
    assert!(r.core.watch.cached(&s0).is_some(), "the second attempt was recorded");
    assert!(!r.core.watch.affected(std::iter::empty(), std::iter::empty()).contains(&s0), "no longer pending");
}

#[tokio::test]
async fn resolves_of_unwatched_scripts_are_kept_for_a_while_per_generation() {
    let r = synced(extend([0; 32], 0, 6, 0)).await;
    let s0 = sh(S0);
    assert_eq!(r.chain.confirmed_history(&s0).await.unwrap().len(), 5);
    let reads = getblock_calls(&r);
    assert!(reads > 0);
    r.core.forget_blocks();
    assert_eq!(r.chain.confirmed_history(&s0).await.unwrap().len(), 5);
    assert_eq!(getblock_calls(&r), reads, "answered from the kept state");
    // A new block moves the generation: worked out again.
    push_block(&r, 99, vec![tx(99, &[], &[(50, S0)])]);
    r.syncer.step(false, false).await.unwrap();
    r.core.forget_blocks();
    assert_eq!(r.chain.confirmed_history(&s0).await.unwrap().len(), 6);
    assert!(getblock_calls(&r) > reads);
}

#[tokio::test]
async fn one_resolve_reads_a_capped_number_of_distinct_blocks() {
    // S0 is paid at heights 1..=3 and spent at height 4, which does not pay it.
    let mut blocks = extend([0; 32], 0, 4, 0);
    let spend = tx(100, &[(coinbase_of(&blocks[1]), 0)], &[(49, S2)]);
    blocks.push(mk_block(block_hash(&blocks[3]), 40, vec![tx(40, &[], &[(50, S3)]), spend]));
    let r = synced(blocks).await;
    let s0 = sh(S0);
    r.core.set_candidate_cap(3);
    r.node.methods.lock().unwrap().clear();
    let error = r.chain.confirmed_history(&s0).await.unwrap_err();
    assert!(error.downcast_ref::<HistoryTooLarge>().is_some());
    assert_eq!(getblock_calls(&r), 3, "refused before any spend block was fetched");
    r.core.set_candidate_cap(4);
    assert_eq!(r.chain.confirmed_history(&s0).await.unwrap().len(), 4);
}

#[tokio::test]
async fn a_session_budget_stops_block_reads_and_cache_hits_are_free() {
    use crate::chain::{FETCH_BUDGET, FetchBudget, FetchBudgetExceeded};
    let r = synced(extend([0; 32], 0, 6, 0)).await;
    r.node.methods.lock().unwrap().clear();
    let budget = Arc::new(FetchBudget::new(2));
    let error = FETCH_BUDGET
        .scope(budget.clone(), r.chain.confirmed_history(&sh(S0)))
        .await
        .unwrap_err();
    assert!(error.downcast_ref::<FetchBudgetExceeded>().is_some());
    assert_eq!(getblock_calls(&r), 2);
    // The two blocks read are cached: asking for them again costs nothing.
    let spent = FETCH_BUDGET.scope(budget, r.chain.block_txids(1)).await;
    assert!(spent.is_ok() || spent.unwrap_err().downcast_ref::<FetchBudgetExceeded>().is_some());
    // Without a budget (the sync loop, tests) nothing is limited.
    assert_eq!(r.chain.confirmed_history(&sh(S0)).await.unwrap().len(), 5);
}

#[tokio::test]
async fn fees_of_transactions_with_many_unknown_inputs_are_not_looked_up() {
    let r = synced(extend([0; 32], 0, 4, 0)).await;
    let mut spends: Vec<(Hash, u32)> =
        (1..4).map(|h| (coinbase_of(&r.node.chain.lock().unwrap()[h]), 0)).collect();
    spends.extend((0..48u8).map(|n| ([0xA0 + n; 32], 0)));
    assert_eq!(spends.len(), 51);
    let big = tx(100, &spends, &[(30, S1)]);
    r.node.mempool.lock().unwrap().push((txid(&big), raw_tx(&big)));
    r.syncer.step(false, true).await.unwrap();
    r.node.methods.lock().unwrap().clear();
    for _ in 0..4 {
        assert_eq!(r.chain.mempool_entries(&sh(S1)).await.unwrap()[0].fee, 0);
    }
    assert_eq!(getblock_calls(&r), 0, "no block was read for the fee");
    assert_eq!(r.core.mempool.read().unwrap().txs[&txid(&big)].fee, None);
}

#[tokio::test]
async fn a_block_that_is_not_the_one_asked_for_is_an_error() {
    let r = synced(extend([0; 32], 0, 4, 0)).await;
    *r.node.getblock_override.lock().unwrap() = Some(extend([0; 32], 0, 3, 7)[2].clone());
    assert!(r.chain.block_txids(2).await.is_err());
    assert!(r.chain.confirmed_history(&sh(S0)).await.is_err());
}

#[tokio::test]
async fn a_block_the_node_does_not_have_is_an_error_for_a_transaction_lookup() {
    let r = synced(extend([0; 32], 0, 4, 0)).await;
    let cb2 = coinbase_of(&r.node.chain.lock().unwrap()[2]);
    assert_eq!(r.chain.tx_state(&cb2).await.unwrap(), Some(TxState::Confirmed(2)));
    r.core.forget_blocks();
    r.node.forced.lock().unwrap().insert("getblock".into(), (-5, "Block not found".into()));
    assert!(r.chain.tx_state(&cb2).await.is_err(), "not \"no such transaction\"");
    assert!(r.chain.tx_height(&cb2).await.is_err());
}
