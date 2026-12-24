//! The background job that stops storing payload bodies the execution client
//! already has.
//!
//! Once a gloas payload is final, its envelope is stored without transactions
//! and withdrawals (`Table::BlindedPayloadEnvelopes`) and completed from
//! `engine_getPayloadBodiesByHashV2` when somebody asks for it. The body is
//! dropped only after the execution client has returned it and the envelope
//! rebuilt from it has the original's root, so a client without the method,
//! or without that body, costs nothing but the disk space.
//!
//! The job is a task of its own with a clone of the store. It shares nothing
//! with the chain actor but the database, and asks the execution client for
//! one batch at a time with a pause after each, so `newPayload` and
//! `forkchoiceUpdated` never queue behind it.

use std::time::{Duration, Instant};

use ethlambda_engine::bodies::{
    GET_PAYLOAD_BODIES_BY_HASH_V2, MAX_PAYLOAD_BODIES_PER_REQUEST, PAYLOAD_BODIES_BATCH_BYTES,
};
use ethlambda_engine::{EngineClient, EngineError};
use ethlambda_storage::Store;
use ethlambda_types::beacon::blinded_envelope::BlindedEnvelope;
use ethlambda_types::primitives::H256;
use tracing::{debug, info, warn};

use crate::metrics;

/// The shortest pause between two batches. The pause is also at least
/// [`PAUSE_PER_WORK`] times what the batch took, so a slow execution client is
/// left alone for longer: the job is busy a fifth of the time at most.
const MIN_PAUSE: Duration = Duration::from_secs(2);
const PAUSE_PER_WORK: u32 = 4;

/// The pause after a batch of which the execution client had no body at all.
/// It lacks a stretch of history, and going through it faster would only read
/// the same rows for nothing.
const NOTHING_FOUND_PAUSE: Duration = Duration::from_secs(15);

/// How often the job looks for newly finalized payloads once it has caught up,
/// and how long it leaves an execution client that failed to answer.
const IDLE_PAUSE: Duration = Duration::from_secs(60);

/// How long an execution client that does not advertise the method is left
/// before it is asked again: it may be upgraded while this node runs.
const UNSUPPORTED_PAUSE: Duration = Duration::from_secs(600);

/// How long the rows a pass left whole wait for the next pass over them.
const RETRY_LEFT_WHOLE: Duration = Duration::from_secs(24 * 60 * 60);

/// What one batch came to.
#[derive(Debug, PartialEq, Eq)]
enum Batch {
    /// No row past the cursor is final yet.
    CaughtUp,
    /// The rows looked at, and how many of them were blinded.
    Done { rows: usize, blinded: usize },
}

#[derive(Debug, thiserror::Error)]
enum BlindError {
    #[error(transparent)]
    Storage(#[from] ethlambda_storage::Error),
    #[error(transparent)]
    Engine(#[from] EngineError),
    #[error(transparent)]
    Task(#[from] tokio::task::JoinError),
}

/// The job's place in the table. In memory only: a restart starts over from
/// the oldest full row, which is where the work left is.
#[derive(Default)]
struct Blinder {
    /// The last row dealt with, blinded or left whole.
    after: Option<(u64, H256)>,
    /// When a row was first left whole since the last pass from the start.
    left_whole_since: Option<Instant>,
}

/// Runs the job for as long as it is polled. The caller drops it at shutdown,
/// which at worst abandons a batch between two atomic writes.
pub async fn blind_finalized_envelopes(store: Store, engine: EngineClient) {
    let mut blinder = Blinder::default();
    // The last answer, to log a change of it only, and whether to ask again.
    let mut supported = None;
    let mut ask = true;
    loop {
        // Asked here rather than read off the startup handshake, which fails
        // when the execution client starts later than this node.
        if ask {
            let Some(answer) = supports_payload_bodies(&engine).await else {
                tokio::time::sleep(IDLE_PAUSE).await;
                continue;
            };
            if supported.replace(answer) != Some(answer) {
                info!(
                    method = GET_PAYLOAD_BODIES_BY_HASH_V2,
                    supported = answer,
                    "Finalized payload bodies are left to the execution client if it serves them"
                );
            }
            if !answer {
                tokio::time::sleep(UNSUPPORTED_PAUSE).await;
                continue;
            }
            ask = false;
        }
        let start = Instant::now();
        let pause = match blinder.blind_batch(&store, &engine).await {
            Ok(Batch::CaughtUp) => {
                blinder.retry_left_whole(RETRY_LEFT_WHOLE);
                IDLE_PAUSE
            }
            Ok(Batch::Done { rows, blinded }) => {
                debug!(rows, blinded, "Blinded finalized payload envelopes");
                if blinded == 0 {
                    NOTHING_FOUND_PAUSE
                } else {
                    MIN_PAUSE.max(start.elapsed() * PAUSE_PER_WORK)
                }
            }
            Err(err) => {
                debug!(%err, "Could not blind finalized payload envelopes; trying again later");
                // The execution client may be another one by now.
                ask = true;
                IDLE_PAUSE
            }
        };
        tokio::time::sleep(pause).await;
    }
}

/// Whether the execution client advertises the method; `None` when it did not
/// answer. One known to be offline is not asked: the chain actor's own calls
/// are what find out that it is back.
async fn supports_payload_bodies(engine: &EngineClient) -> Option<bool> {
    if engine.is_offline() {
        return None;
    }
    let theirs = engine
        .exchange_capabilities(ethlambda_engine::ETHLAMBDA_ENGINE_CAPABILITIES)
        .await
        .ok()?;
    Some(
        theirs
            .iter()
            .any(|method| method == GET_PAYLOAD_BODIES_BY_HASH_V2),
    )
}

impl Blinder {
    /// Blinds the next batch of finalized envelopes, oldest first.
    ///
    /// On an error the cursor stays, so the same rows are tried again. A row
    /// whose body the execution client does not have, or has differently, is
    /// left whole and passed over until [`Self::retry_left_whole`].
    async fn blind_batch(
        &mut self,
        store: &Store,
        engine: &EngineClient,
    ) -> Result<Batch, BlindError> {
        let after = self.after;
        let reader = store.clone();
        // The roots of up to `PAYLOAD_BODIES_BATCH_BYTES` of payloads are
        // computed here, so off the async workers with the reads.
        let batch = tokio::task::spawn_blocking(move || -> Result<Vec<_>, BlindError> {
            let Some(floor) = reader.envelope_blinding_floor()? else {
                return Ok(Vec::new());
            };
            let envelopes = reader.full_envelopes_after(
                after,
                floor,
                MAX_PAYLOAD_BODIES_PER_REQUEST,
                PAYLOAD_BODIES_BATCH_BYTES,
            )?;
            Ok(envelopes
                .into_iter()
                .map(|(slot, root, envelope)| (slot, root, BlindedEnvelope::from(envelope)))
                .collect())
        })
        .await??;
        let Some(&(last_slot, last_root, _)) = batch.last() else {
            return Ok(Batch::CaughtUp);
        };

        let rows = batch.len();
        let blinded = batch
            .iter()
            .map(|(_, _, blinded)| blinded.clone())
            .collect();
        let rebuilt = engine.rebuild_envelopes_to_blind(blinded).await?;
        // `Some` means the rebuilt envelope has the original's root.
        let confirmed: Vec<_> = batch
            .into_iter()
            .zip(rebuilt)
            .filter_map(|(row, rebuilt)| rebuilt.is_some().then_some(row))
            .collect();
        let left_whole = rows - confirmed.len();
        let blinded = if confirmed.is_empty() {
            0
        } else {
            let writer = store.clone();
            tokio::task::spawn_blocking(move || writer.blind_envelopes(confirmed)).await??
        };
        metrics::inc_envelopes_blinded(blinded);

        self.after = Some((last_slot, last_root));
        if left_whole > 0 {
            if self.left_whole_since.is_none() {
                warn!(
                    left_whole,
                    through_slot = last_slot,
                    "The execution client did not give back some finalized payload bodies; those envelopes stay whole"
                );
            }
            self.left_whole_since.get_or_insert_with(Instant::now);
        }
        Ok(Batch::Done { rows, blinded })
    }

    /// Goes back to the oldest full row once rows have been left whole for
    /// `wait`. Only called when caught up, so a pass is never cut short.
    fn retry_left_whole(&mut self, wait: Duration) {
        if self
            .left_whole_since
            .is_some_and(|since| since.elapsed() >= wait)
        {
            *self = Self::default();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ethlambda_engine::mock::{MockBodies, Mode};
    use ethlambda_storage::{
        HeldEnvelope, StorageBackend, StorageReadView, StorageWriteBatch, backend::InMemoryBackend,
    };
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::containers::{SignedBeaconBlock, capella::Withdrawal, gloas};
    use ethlambda_types::beacon::preset;
    use ethlambda_types::beacon::primitives::ExecutionAddress;
    use ethlambda_types::checkpoint::Checkpoint;
    use libssz::SszEncode as _;

    use super::*;

    fn block(slot: u64) -> SignedBeaconBlock {
        SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
            message: gloas::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root: H256::ZERO,
                state_root: H256::ZERO,
                body: Default::default(),
            },
            signature: Default::default(),
        })
    }

    fn envelope(slot: u64, root: H256) -> gloas::SignedExecutionPayloadEnvelope {
        let withdrawal = Withdrawal {
            index: slot,
            validator_index: 5,
            address: ExecutionAddress::repeat_byte(6),
            amount: 32,
        };
        let payload = gloas::ExecutionPayload {
            parent_hash: H256::ZERO,
            fee_recipient: ExecutionAddress::ZERO,
            state_root: H256::ZERO,
            receipts_root: H256::ZERO,
            logs_bloom: vec![0u8; preset::BYTES_PER_LOGS_BLOOM].try_into().unwrap(),
            prev_randao: H256::ZERO,
            block_number: slot,
            gas_limit: 60_000_000,
            gas_used: 0,
            timestamp: 0,
            extra_data: Default::default(),
            base_fee_per_gas: Default::default(),
            block_hash: H256::repeat_byte(slot as u8),
            transactions: vec![vec![slot as u8; 300].into(), vec![2u8; 9].into()]
                .try_into()
                .unwrap(),
            withdrawals: vec![withdrawal].try_into().unwrap(),
            blob_gas_used: 0,
            excess_blob_gas: 0,
            block_access_list: vec![0xc1, 0x80].into(),
            slot_number: slot,
        };
        gloas::SignedExecutionPayloadEnvelope {
            message: gloas::ExecutionPayloadEnvelope {
                payload,
                execution_requests: Default::default(),
                builder_index: 3,
                beacon_block_root: root,
                parent_beacon_block_root: H256::ZERO,
            },
            signature: Default::default(),
        }
    }

    /// A store whose block at `finalized` is the finalized one, and the
    /// envelopes of slots 1 to `total`, all stored whole.
    fn store_with(
        backend: Arc<dyn StorageBackend>,
        finalized: u64,
        total: u64,
    ) -> (Store, Vec<gloas::SignedExecutionPayloadEnvelope>) {
        let blocks: Vec<_> = (1..=total).map(block).collect();
        let checkpoint = Checkpoint {
            slot: finalized,
            root: blocks[finalized as usize - 1].message_hash_tree_root(),
        };
        let mut store =
            Store::init_beacon(backend, 0, Config::mainnet(), H256::ZERO, checkpoint, 0);
        let mut envelopes = Vec::new();
        for (slot, block) in (1..).zip(blocks) {
            let root = block.message_hash_tree_root();
            store.insert_signed_block(root, block).unwrap();
            let envelope = envelope(slot, root);
            store.insert_verified_payload(slot, &envelope);
            envelopes.push(envelope);
        }
        (store, envelopes)
    }

    fn is_whole(store: &Store, envelope: &gloas::SignedExecutionPayloadEnvelope) -> bool {
        let root = envelope.message.beacon_block_root;
        match store.get_execution_payload_envelope(&root).unwrap() {
            Some(HeldEnvelope::Full(held)) => {
                assert_eq!(&held, envelope);
                true
            }
            Some(HeldEnvelope::Blinded(_)) => false,
            None => panic!("the envelope of {root} is lost"),
        }
    }

    /// Everything below the finalized block is blinded, in one request, and
    /// what the execution client returns rebuilds it byte for byte. The
    /// finalized block's envelope and the ones after it stay whole.
    #[tokio::test]
    async fn finalized_envelopes_are_blinded_and_rebuild_byte_for_byte() {
        let (store, envelopes) = store_with(Arc::new(InMemoryBackend::new()), 4, 5);
        let (engine, mock) = MockBodies::start().await;
        envelopes.iter().for_each(|envelope| mock.hold(envelope));
        let mut blinder = Blinder::default();

        let batch = blinder.blind_batch(&store, &engine).await.unwrap();

        let all = Batch::Done {
            rows: 3,
            blinded: 3,
        };
        assert_eq!(batch, all);
        assert_eq!(mock.requests(), vec![3]);
        let whole: Vec<bool> = envelopes.iter().map(|e| is_whole(&store, e)).collect();
        assert_eq!(whole, vec![false, false, false, true, true]);
        for envelope in &envelopes[..3] {
            let root = envelope.message.beacon_block_root;
            let held = store.get_execution_payload_envelope(&root).unwrap();
            let Some(HeldEnvelope::Blinded(blinded)) = held else {
                panic!("not blinded");
            };
            let rebuilt = engine.rebuild_envelopes_to_serve(vec![blinded]).await;
            let rebuilt = rebuilt.unwrap().pop().flatten().expect("rebuilt");
            assert_eq!(rebuilt.to_ssz(), envelope.to_ssz());
        }
        let batch = blinder.blind_batch(&store, &engine).await.unwrap();
        assert_eq!(batch, Batch::CaughtUp);
    }

    /// A batch names no more hashes than every execution client must accept.
    #[tokio::test]
    async fn a_long_history_is_asked_for_in_batches() {
        let (store, envelopes) = store_with(Arc::new(InMemoryBackend::new()), 41, 41);
        let (engine, mock) = MockBodies::start().await;
        envelopes.iter().for_each(|envelope| mock.hold(envelope));
        let mut blinder = Blinder::default();

        while blinder.blind_batch(&store, &engine).await.unwrap() != Batch::CaughtUp {}

        assert_eq!(mock.requests(), vec![32, 8]);
        assert!(!envelopes[..40].iter().any(|e| is_whole(&store, e)));
    }

    /// A body the execution client lacks, or has differently, leaves its row
    /// whole and does not hold up the others. The next pass takes it.
    #[tokio::test]
    async fn a_missing_or_different_body_leaves_the_row_whole_until_the_next_pass() {
        let (store, envelopes) = store_with(Arc::new(InMemoryBackend::new()), 4, 4);
        let (engine, mock) = MockBodies::start().await;
        let mut other = envelopes[1].clone();
        other.message.payload.withdrawals = Default::default();
        mock.hold(&other);
        mock.hold(&envelopes[2]);
        let mut blinder = Blinder::default();

        let batch = blinder.blind_batch(&store, &engine).await.unwrap();

        let one = Batch::Done {
            rows: 3,
            blinded: 1,
        };
        assert_eq!(batch, one);
        let whole: Vec<bool> = envelopes.iter().map(|e| is_whole(&store, e)).collect();
        assert_eq!(whole, vec![true, true, false, true]);

        // Passed over until a pass from the start is due.
        envelopes.iter().for_each(|envelope| mock.hold(envelope));
        blinder.retry_left_whole(RETRY_LEFT_WHOLE);
        let batch = blinder.blind_batch(&store, &engine).await.unwrap();
        assert_eq!(batch, Batch::CaughtUp);
        blinder.retry_left_whole(Duration::ZERO);
        blinder.blind_batch(&store, &engine).await.unwrap();
        assert!(!envelopes[..3].iter().any(|e| is_whole(&store, e)));
    }

    /// Without the method no envelope is touched and no body is asked for.
    #[tokio::test]
    async fn an_execution_client_without_the_method_leaves_every_row_whole() {
        let (store, envelopes) = store_with(Arc::new(InMemoryBackend::new()), 3, 3);
        let (engine, mock) = MockBodies::start().await;
        assert_eq!(supports_payload_bodies(&engine).await, Some(true));
        mock.set_mode(Mode::WithoutMethod);
        assert_eq!(supports_payload_bodies(&engine).await, Some(false));

        // Nor when it stops offering it after the job has asked.
        let mut blinder = Blinder::default();
        assert!(blinder.blind_batch(&store, &engine).await.is_err());
        assert!(envelopes.iter().all(|e| is_whole(&store, e)));
        assert_eq!(blinder.after, None);
    }

    /// An execution client that does not answer in time changes nothing, and
    /// the same rows are asked for again.
    #[tokio::test(start_paused = true)]
    async fn an_execution_client_that_times_out_leaves_every_row_whole() {
        let (store, envelopes) = store_with(Arc::new(InMemoryBackend::new()), 3, 3);
        let (engine, mock) = MockBodies::start().await;
        mock.set_mode(Mode::Silent);
        let mut blinder = Blinder::default();

        let err = blinder.blind_batch(&store, &engine).await.unwrap_err();

        assert!(matches!(err, BlindError::Engine(EngineError::Timeout(_))));
        assert!(envelopes.iter().all(|e| is_whole(&store, e)));
        assert_eq!(blinder.after, None);
        assert!(!engine.is_offline());
    }

    /// Commits nothing while `failing`: what a crash before the commit leaves.
    #[derive(Default)]
    struct CrashingBackend {
        inner: InMemoryBackend,
        failing: Arc<std::sync::atomic::AtomicBool>,
    }

    struct CrashingBatch {
        inner: Box<dyn StorageWriteBatch>,
        failing: Arc<std::sync::atomic::AtomicBool>,
    }

    type StorageError = Box<dyn std::error::Error + Send + Sync>;

    impl StorageBackend for CrashingBackend {
        fn begin_read(&self) -> Result<Box<dyn StorageReadView + '_>, StorageError> {
            self.inner.begin_read()
        }

        fn begin_write(&self) -> Result<Box<dyn StorageWriteBatch + 'static>, StorageError> {
            Ok(Box::new(CrashingBatch {
                inner: self.inner.begin_write()?,
                failing: Arc::clone(&self.failing),
            }))
        }
    }

    impl StorageWriteBatch for CrashingBatch {
        fn put_batch(
            &mut self,
            table: ethlambda_storage::Table,
            batch: Vec<(Vec<u8>, Vec<u8>)>,
        ) -> Result<(), StorageError> {
            self.inner.put_batch(table, batch)
        }

        fn delete_batch(
            &mut self,
            table: ethlambda_storage::Table,
            keys: Vec<Vec<u8>>,
        ) -> Result<(), StorageError> {
            self.inner.delete_batch(table, keys)
        }

        fn delete_range(
            &mut self,
            table: ethlambda_storage::Table,
            from: &[u8],
            to: &[u8],
        ) -> Result<(), StorageError> {
            self.inner.delete_range(table, from, to)
        }

        fn commit(self: Box<Self>) -> Result<(), StorageError> {
            if self.failing.load(std::sync::atomic::Ordering::Acquire) {
                return Err("crashed before the commit".into());
            }
            self.inner.commit()
        }
    }

    /// The two rows change in one commit, the job's only write: a crash before
    /// it leaves the envelope whole, and one after it leaves it blinded.
    #[tokio::test]
    async fn a_crash_between_the_steps_loses_no_envelope() {
        let backend = CrashingBackend::default();
        let failing = Arc::clone(&backend.failing);
        let (store, envelopes) = store_with(Arc::new(backend), 3, 3);
        let (engine, mock) = MockBodies::start().await;
        envelopes.iter().for_each(|envelope| mock.hold(envelope));
        let mut blinder = Blinder::default();

        failing.store(true, std::sync::atomic::Ordering::Release);
        assert!(blinder.blind_batch(&store, &engine).await.is_err());
        assert!(envelopes.iter().all(|e| is_whole(&store, e)));

        failing.store(false, std::sync::atomic::Ordering::Release);
        blinder.blind_batch(&store, &engine).await.unwrap();
        assert!(!envelopes[..2].iter().any(|e| is_whole(&store, e)));
    }
}
