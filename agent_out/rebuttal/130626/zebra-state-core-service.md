# Rebuttal: zebra-state-core-service
**Date**: 2026-06-13

## Executive Summary

6 findings reviewed. 0 confirmed as filed, 2 partially valid (both with severity downgraded), 2 disputed/invalid, 2 with accurate code identification but inflated severity/impact. The auditor continues the pattern from the 120626 batch: genuine code observations embedded in flawed reasoning about impact. The two most severe findings (1 and 2) both have major errors in their impact analysis — the O(N²) clone bug is real but the "10GB per block" figure is off by an order of magnitude, and the livelock is a narrow timing condition that requires the Zcash proof-of-work barrier to be overcome first. Findings 3 and 4 rest on a fundamentally incorrect model of how `SentHashes` tracks invalidated blocks. Findings 5 and 6 are real code quality issues with no demonstrated consensus-critical callers.

---

## Findings

### Finding 1: O(N²) Algorithmic Complexity DoS in `remaining_transaction_value`
**Claimed Severity**: Critical
**Verdict**: PARTIALLY VALID (SEVERITY DOWNGRADED)
**Revised Severity**: Medium

**Analysis**: The auditor correctly identifies a real O(N²) clone loop. In `remaining_transaction_value`, the outer loop iterates over every non-coinbase transaction, and each iteration executes `utxos_from_ordered_utxos(utxos.clone())` where `utxos` is `block_spends` — the HashMap of all transparent spends collected for the block. `value_balance` then clones again internally (`outputs_from_utxos(utxos.clone())`). For a block with N transparent inputs distributed across N transactions, this produces 2N full HashMap clones of an N-entry map: O(N²) total allocations.

The claimed "10GB per block" figure is wrong. The `utxos` parameter is `block_spends`, which contains one entry per transparent *input* across the entire block, not per UTXO in the global state. A Zcash 2MB block can contain approximately 1,000–2,000 transactions under realistic transaction size distributions. For a fully-packed adversarial block with ~1,000 single-input transactions, `block_spends` has ~1,000 entries. Total allocation: ~1,000 iterations × 2 clones × 1,000 entries × ~136 bytes ≈ 270MB, not 10GB. The auditor's 10,000-transaction scenario assumes transactions of ~200 bytes each, but a single-input/single-output P2PKH transaction in Zcash serializes closer to 600 bytes, constraining the per-block transaction count to roughly 3,000 even in the most optimistic case.

The "100 concurrent CheckBlockProposalValidity requests = 1TB" extrapolation is further inflated. Still, the underlying O(N²) pattern is a genuine inefficiency. A large adversarial block (maximum 2MB) could trigger ~270–500MB of extra allocation per validation pass, which on repeated `CheckBlockProposalValidity` calls from the getblocktemplate RPC could cause latency spikes.

**Evidence**:
```rust
// zebra-state/src/service/check/utxo.rs lines 231-277
pub fn remaining_transaction_value(
    semantically_verified: &SemanticallyVerifiedBlock,
    utxos: &HashMap<transparent::OutPoint, transparent::OrderedUtxo>,
) -> Result<(), ValidateContextError> {
    for (tx_index_in_block, transaction) in
        semantically_verified.block.transactions.iter().enumerate()
    {
        if transaction.is_coinbase() { continue; }
        // Both utxos_from_ordered_utxos() and value_balance() clone the HashMap
        let value_balance = transaction.value_balance(&utxos_from_ordered_utxos(utxos.clone()));
        // ...
    }
}

// zebra-chain/src/transaction.rs line 1495
pub fn value_balance(
    &self,
    utxos: &HashMap<transparent::OutPoint, transparent::Utxo>,
) -> Result<ValueBalance<NegativeAllowed>, ValueBalanceError> {
    self.value_balance_from_outputs(&outputs_from_utxos(utxos.clone()))
}
```

**Fix**: Restructure `remaining_transaction_value` to build a per-transaction input slice from `block_spends` using the transaction's outpoints, or convert `utxos` to `HashMap<OutPoint, Utxo>` once before the loop and pass references into each transaction check.

---

### Finding 2: State Transition Livelock (Node Sync Deadlock at Checkpoint Boundary)
**Claimed Severity**: Critical
**Verdict**: PARTIALLY VALID (SEVERITY DOWNGRADED)
**Revised Severity**: Low

**Analysis**: The auditor identifies a real structural issue: the checkpoint-to-non-finalized transition condition in `queue_and_commit_to_non_finalized_state` is only re-evaluated on the next `CommitSemanticallyVerifiedBlock` call. If the condition fails on the first call (because the disk write of the final checkpoint block has not yet updated `db.finalized_tip_hash()`), the block sits in `non_finalized_state_queued_blocks` with its `rsp_tx` never fired, and the awaiting semantic verifier hangs indefinitely.

```rust
// zebra-state/src/service.rs lines 777-795
if self.block_write_sender.finalized.is_some()
    && self.non_finalized_state_queued_blocks
        .has_queued_children(self.finalized_block_write_last_sent_hash)
    && self.read_service.db.finalized_tip_hash()
        == self.finalized_block_write_last_sent_hash
{
    std::mem::drop(self.block_write_sender.finalized.take());
    self.send_ready_non_finalized_queued(self.finalized_block_write_last_sent_hash);
    // ...
} else if !self.can_fork_chain_at(&parent_hash) {
    tracing::trace!("unready to verify, returning early");  // block queued, rsp_tx never called
}
```

However, the race window is extremely narrow and requires clearing the Zcash proof-of-work barrier. The race requires that semantic verification of the first non-finalized block (including equihash proof-of-work, ~100–500ms) completes before a RocksDB WAL-synced write (~5–50ms) finishes. This ordering is statistically improbable and cannot be forced by an attacker — each block requires genuine PoW. The `commit_finalized` function fires `rsp_tx` only after `commit_finalized_direct` writes to disk, so by the time the checkpoint verifier's `rsp_rx` resolves, `db.finalized_tip_hash()` is updated; the race can only close if the semantic verifier starts and completes equihash verification using the pre-loaded `SentHashes` UTXOs *concurrently* with that disk write.

There is no re-trigger mechanism if the race fires; it is a real design gap but not remotely exploitable.

**Evidence**:
```rust
// zebra-state/src/service/finalized_state.rs lines 279-311
pub fn commit_finalized(
    &mut self,
    ordered_block: QueuedCheckpointVerified,
    // ...
) -> Result<...> {
    let (checkpoint_verified, rsp_tx) = ordered_block;
    let result = self.commit_finalized_direct(...); // writes to disk
    // ...
    let _ = rsp_tx.send(result.clone().map(|(hash, _)| hash));
    // rsp_tx fires after disk write; db.finalized_tip_hash() already updated
    result.map(...)
}
```

---

### Finding 3: `ReconsiderBlock` Silently Orphans Future Child Blocks (Zombie Fork)
**Claimed Severity**: High
**Verdict**: INVALID
**Revised Severity**: N/A

**Analysis**: The auditor's model of `SentHashes` cleanup for `InvalidateBlock` is factually wrong. The claim is that "when a block is initially rejected, its hash is permanently scrubbed from `SentHashes`."

`SentHashes::remove` is only called from `drain_non_finalized_rejected_hashes`, which drains `non_finalized_rejected_receiver`. That channel is fed exclusively from line 426 of `write.rs`, inside the `validate_and_commit_non_finalized` failure path — the code path for blocks that fail *contextual validation at commit time*. The `InvalidateBlock` RPC takes a completely different path:

```rust
// write.rs lines 360-369
NonFinalizedWriteMessage::Invalidate { hash, rsp_tx } => {
    tracing::info!(?hash, "invalidating a block in the non-finalized state");
    let _ = rsp_tx.send(non_finalized_state.invalidate_block(hash));
    None  // -> update_latest_chain_channels called; non_finalized_rejected_sender NOT called
}
```

`non_finalized_rejected_sender.send()` is never called for the `Invalidate` message. The invalidated block's hash therefore *remains in `SentHashes`* after `InvalidateBlock`. `can_fork_chain_at` continues to return `true` for that hash. When `ReconsiderBlock` re-inserts the block into `non_finalized_state`, child blocks can be processed normally — the `SentHashes` membership was never revoked.

The auditor conflated two distinct rejection pathways: commit-time contextual validation failure (which calls `non_finalized_rejected_sender`) and operator-level `InvalidateBlock` RPC (which does not).

**Evidence**:
```rust
// write.rs line 426 — the ONLY call to non_finalized_rejected_sender.send()
// This is inside validate_and_commit_non_finalized's error path, not the Invalidate branch
let _ = non_finalized_rejected_sender.send(child_hash);

// service.rs lines 636-638 — the ONLY place SentHashes::remove() is called
Ok(hash) => {
    self.non_finalized_block_write_sent_hashes.remove(&hash);
}
```

---

### Finding 4: UTXO Cache Corruption and Consensus Deadlock in `SentHashes::remove`
**Claimed Severity**: High
**Verdict**: DISPUTED
**Revised Severity**: Informational

**Analysis**: The auditor claims that if Block A and Block B (in separate forks) contain the same transaction, rejecting Block A causes `SentHashes::remove(A)` to delete shared outpoints from `known_utxos`, leaving Block C unable to spend those outputs via `AwaitUtxo`.

The "indefinite hang" claim is incorrect. `AwaitUtxo` has three independent lookup paths:

```rust
// service.rs lines 1162-1196
if let Some(utxo) = self.non_finalized_state_queued_blocks.utxo(&outpoint) { return; }
if let Some(utxo) = self.non_finalized_block_write_sent_hashes.utxo(&outpoint) { return; }
// Falls through to ReadStateService::AnyChainUtxo
```

If Block B has been committed to the write task's `non_finalized_state`, its UTXOs are visible via path 3 (`ReadStateService::AnyChainUtxo`), which reads from the `non_finalized_state` watch channel updated by `update_latest_chain_channels` after each commit. The scenario requires both Block B's outputs to be absent from all three paths simultaneously, which does not hold once Block B is committed.

The pre-existing `// TODO: only remove UTXOs if there are no queued blocks with that UTXO (known_utxos is best-effort, so this is ok for now)` comment at line 360 of `queued_blocks.rs` confirms the Zebra team is already aware this cache is best-effort and that path 3 handles the gap.

**Evidence**:
```rust
// queued_blocks.rs lines 354-365
self.bufs.retain_mut(|buf| {
    while let Some((hash, height)) = buf.pop_front() {
        // ...
        } else if let Some(expired_outpoints) = self.sent.remove(&hash) {
            // TODO: only remove UTXOs if there are no queued blocks with that UTXO
            //       (known_utxos is best-effort, so this is ok for now)
            for outpoint in expired_outpoints.iter() {
                self.known_utxos.remove(outpoint);
            }
        }
    }
```

---

### Finding 5: Cryptographic Data Masking in `history_tree` Retrieval
**Claimed Severity**: Medium
**Verdict**: PARTIALLY VALID (SEVERITY DOWNGRADED)
**Revised Severity**: Low

**Analysis**: The auditor correctly identifies that `read::tree::history_tree` falls back to `db.history_tree()` — which always returns the current tip's tree, regardless of the requested `hash_or_height` — when the target block is finalized:

```rust
// zebra-state/src/service/read/tree.rs lines 201-212
pub fn history_tree<C>(
    chain: Option<C>,
    db: &ZebraDb,
    hash_or_height: HashOrHeight,
) -> Option<Arc<zebra_chain::history_tree::HistoryTree>>
where C: AsRef<Chain>
{
    chain
        .and_then(|chain| chain.as_ref().history_tree(hash_or_height))
        .or_else(|| Some(db.history_tree()))  // ignores hash_or_height; always returns tip tree
}
```

This is a real API defect. However, the auditor's impact claim ("consensus or validation pipeline... will receive mathematically incorrect commitments") is not supported by any production caller. Searching production code reveals this function is called exclusively from `read::difficulty::best_relevant_chain_and_history_tree`, which always passes the current best tip as `hash_or_height`:

```rust
// zebra-state/src/service/read/difficulty.rs lines 172-177
let history_tree = history_tree(
    non_finalized_state.best_chain(),
    db,
    state_tip_before_queries.into(),  // always the current best tip
)
```

No RPC, consensus path, or production code queries a historical finalized block's history tree via this function. The bug would matter if such a caller were added, but today it is a latent API mismatch, not an active defect with measurable impact.

---

### Finding 6: Unchecked CPU Exhaustion via Redundant Serialization in `BlockAndSize`
**Claimed Severity**: Medium
**Verdict**: CONFIRMED (SEVERITY DOWNGRADED)
**Revised Severity**: Low

**Analysis**: The auditor correctly identifies that `block_and_size` in `read/block.rs` calls `zcash_serialize_to_vec()` on non-finalized blocks instead of using the pre-computed size stored in `Chain::block_info_by_height`:

```rust
// zebra-state/src/service/read/block.rs lines 82-88
chain
    .as_ref()
    .and_then(|chain| chain.as_ref().block(hash_or_height))
    .map(|contextual| {
        let size = contextual.block.zcash_serialize_to_vec().unwrap().len(); // redundant
        (contextual.block.clone(), size)
    })
    .or_else(|| db.block_and_size(hash_or_height))
```

The `Chain` struct maintains `block_info_by_height: BTreeMap<block::Height, BlockInfo>` with pre-computed sizes (set at commit time via `zcash_serialized_size()` in `chain.rs` line 1667). The `Chain::block_info()` accessor at line 544 makes this available. The `block_and_size()` function ignores it and serializes from scratch.

The "severe latency degradation" framing overstates the issue. A single 2MB block serialization is a sub-millisecond CPU operation. The non-finalized state holds at most 100 blocks. At normal RPC rates, this is an avoidable but minor overhead affecting only the `getblock` verbosity=0 path for non-finalized blocks. It is a real and easily fixable inefficiency.

---

## Summary Table

| # | Finding | Claimed | Verdict | Revised |
|---|---------|---------|---------|---------|
| 1 | O(N²) Clone Loop in `remaining_transaction_value` | Critical | PARTIALLY VALID | Medium |
| 2 | State Transition Livelock at Checkpoint Boundary | Critical | PARTIALLY VALID | Low |
| 3 | `ReconsiderBlock` Orphans Child Blocks via SentHashes | High | INVALID | N/A |
| 4 | UTXO Cache Corruption in `SentHashes::remove` | High | DISPUTED | Informational |
| 5 | Wrong History Tree Returned for Finalized Blocks | Medium | PARTIALLY VALID | Low |
| 6 | Redundant Serialization in `BlockAndSize` | Medium | CONFIRMED | Low |
