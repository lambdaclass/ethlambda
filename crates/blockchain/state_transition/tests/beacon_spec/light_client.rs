//! The `light_client` runner.
//!
//! Four handlers, following `tests/formats/light_client` of the pinned
//! specification:
//!
//! - `single_merkle_proof`: one branch of a state or a block body. The branch
//!   this crate builds has to be the fixture's, node for node.
//! - `update_ranking`: updates listed from best to worst, which every pair of
//!   them has to agree with.
//! - `sync`: a light client store driven through updates, forced updates and
//!   fork upgrades.
//! - `data_collection`: a full node importing blocks and changing heads, which
//!   after each head has to hold exactly the light client data listed.
//!
//! The release ships the last three for the minimal preset only.
//!
//! A light client object's fork is written as the fork digest it would travel
//! under, so it is found by comparing digests (see [`fork_of_digest`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use ethlambda_state_transition::beacon::ForkName;
use ethlambda_state_transition::beacon::config::Config;
use ethlambda_state_transition::beacon::constants::GENESIS_SLOT;
use ethlambda_state_transition::beacon::containers::{
    BeaconState, Checkpoint, SignedBeaconBlock, altair, bellatrix, capella, deneb, electra, gloas,
    heze,
};
use ethlambda_state_transition::beacon::helpers::misc::{
    compute_epoch_at_slot, compute_start_slot_at_epoch,
};
use ethlambda_state_transition::beacon::light_client::{
    self, LightClientBootstrap, LightClientHeader, LightClientStateProofs, LightClientStore,
    LightClientUpdate, StateGindices,
};
use ethlambda_state_transition::beacon::preset::{
    MIN_SYNC_COMMITTEE_PARTICIPANTS, Preset, epochs_per_sync_committee_period, slots_per_epoch,
};
use ethlambda_state_transition::beacon::primitives::{
    Bytes32, Epoch, ForkDigest, HashTreeRoot as _, Root, Slot, Version,
};
use ethlambda_state_transition::beacon::stf::{self, ExecutionEngine, OwnedBlockCaches};
use ethlambda_types::beacon::fork_digest::compute_fork_digest;
use ethlambda_types::beacon::serde_helpers::hex_array;
use libssz::SszDecode;
use libtest_mimic::Trial;

use super::{
    Case, case_config, collect_all_handlers, lean_is_not_a_fixture_fork, pq_is_not_a_fixture_fork,
    preset,
};

/// The handlers the release ships for the preset this run tests.
fn handlers() -> &'static [&'static str] {
    match Preset::active() {
        Preset::Mainnet => &["single_merkle_proof"],
        Preset::Minimal => &[
            "single_merkle_proof",
            "update_ranking",
            "sync",
            "data_collection",
        ],
    }
}

pub fn trials() -> Vec<Trial> {
    let cases = collect_all_handlers(preset(), "light_client");

    let mut trials: Vec<Trial> = handlers()
        .iter()
        .map(|expected| {
            let matched = cases
                .iter()
                .filter(|(handler, _)| handler == expected)
                .count();
            super::discovery_trial(&format!("light_client/{expected}"), matched)
        })
        .collect();

    for (handler, case) in cases {
        trials.push(super::case_trial(
            "light_client",
            case,
            move |case| match handler.as_str() {
                "single_merkle_proof" => single_merkle_proof(case),
                "update_ranking" => update_ranking(case),
                "sync" => sync(case),
                "data_collection" => data_collection(case),
                _ => Err(format!("no runner is mapped for light_client/{handler}")),
            },
        ));
    }
    trials
}

/// The fork whose objects travel under `digest` on this case's network.
///
/// A digest moves at every fork and, from fulu on, at every blob schedule
/// entry, so those epochs are the only ones that can have introduced it.
fn fork_of_digest(
    config: &Config,
    genesis_validators_root: Root,
    digest: ForkDigest,
) -> Result<ForkName, String> {
    let forks = ForkName::ALL
        .into_iter()
        .map(|fork| config.fork_epoch(fork));
    let blob_parameters = config.blob_schedule.iter().map(|entry| entry.epoch);
    forks
        .chain(blob_parameters)
        .find(|epoch| compute_fork_digest(config, genesis_validators_root, *epoch) == digest)
        .map(|epoch| config.fork_at_epoch(epoch))
        .ok_or_else(|| format!("no fork has the digest 0x{}", hex::encode(digest)))
}

fn fork_of_version(config: &Config, version: Version) -> Result<ForkName, String> {
    ForkName::ALL
        .into_iter()
        .find(|fork| config.fork_version(*fork) == version)
        .ok_or_else(|| format!("no fork has the version 0x{}", hex::encode(version)))
}

fn check_eq<T: PartialEq + std::fmt::Debug>(
    what: &str,
    actual: T,
    expected: T,
) -> Result<(), String> {
    if actual == expected {
        return Ok(());
    }
    Err(format!("{what} is {actual:?}, expected {expected:?}"))
}

// ---------------------------------------------------------------------------
// single_merkle_proof
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct Proof {
    leaf: Bytes32,
    leaf_index: u64,
    branch: Vec<Bytes32>,
}

fn single_merkle_proof(case: &Case) -> Result<(), String> {
    let expected: Proof = case.yaml("proof");
    let gindices = StateGindices::of(case.fork);

    // Each arm reads the leaf out of the object itself, so that a branch proving
    // some other field cannot pass.
    let (leaf, gindex, branch, root) = match case.suite.as_str() {
        "BeaconState" => {
            let state = BeaconState::from_ssz(case.fork, &case.ssz_bytes("object"))
                .map_err(|err| format!("state decode failed: {err:?}"))?;
            let (current, next) = state.sync_committees().map_err(|err| err.to_string())?;
            let proofs = LightClientStateProofs::new(&state).map_err(|err| err.to_string())?;
            let root = state.hash_tree_root();
            check_eq("the proofs' state root", proofs.state_root, root)?;
            let (leaf, gindex, branch) = match case.name.as_str() {
                "current_sync_committee_merkle_proof" => (
                    current.hash_tree_root(),
                    gindices.current_sync_committee,
                    proofs.current_sync_committee_branch,
                ),
                "next_sync_committee_merkle_proof" => (
                    next.hash_tree_root(),
                    gindices.next_sync_committee,
                    proofs.next_sync_committee_branch,
                ),
                "finality_root_merkle_proof" => (
                    state.finalized_checkpoint().root,
                    gindices.finalized_root,
                    proofs.finality_branch,
                ),
                other => return Err(format!("no state proof is mapped for {other}")),
            };
            (leaf, gindex, branch, root)
        }
        "BeaconBlockBody" => {
            let block = block_with_body(case)?;
            let header = light_client::block_to_light_client_header(&block);
            let root = block.body_root();
            check_eq("the header's body root", header.beacon().body_root, root)?;
            let (leaf, gindex, branch) = match header {
                LightClientHeader::Capella(header) => (
                    header.execution.hash_tree_root(),
                    light_client::EXECUTION_PAYLOAD_GINDEX,
                    header.execution_branch.to_vec(),
                ),
                LightClientHeader::Deneb(header)
                | LightClientHeader::Electra(header)
                | LightClientHeader::Fulu(header) => (
                    header.execution.hash_tree_root(),
                    light_client::EXECUTION_PAYLOAD_GINDEX,
                    header.execution_branch.to_vec(),
                ),
                LightClientHeader::Gloas(header) | LightClientHeader::Heze(header) => (
                    header.execution_block_hash,
                    light_client::EXECUTION_BLOCK_HASH_GINDEX_GLOAS,
                    header.execution_branch.to_vec(),
                ),
                LightClientHeader::Altair(_) | LightClientHeader::Bellatrix(_) => {
                    return Err(format!("{} proves nothing about execution", case.fork));
                }
            };
            (leaf, gindex, branch, root)
        }
        other => return Err(format!("no object is mapped for {other}")),
    };

    check_eq("the leaf", leaf, expected.leaf)?;
    check_eq("the generalized index", gindex, expected.leaf_index)?;
    check_eq("the branch", &branch, &expected.branch)?;

    let proves = |gindex| {
        light_client::is_valid_normalized_merkle_branch(
            expected.leaf,
            &expected.branch,
            gindex,
            light_client::floorlog2(gindex),
            root,
        )
    };
    if !proves(expected.leaf_index) {
        return Err("the fixture's branch did not verify".to_string());
    }
    // The index is load-bearing: the sibling's folds the other way. Not where
    // the two are equal, as in a genesis state, whose sync committees are one
    // and the same and whose finalized checkpoint is all zero.
    if expected.branch[0] != expected.leaf && proves(expected.leaf_index ^ 1) {
        return Err("the branch verified at its sibling's index".to_string());
    }
    Ok(())
}

/// A block of the case's fork around its `object`, a body.
fn block_with_body(case: &Case) -> Result<SignedBeaconBlock, String> {
    fn body<T: SszDecode>(case: &Case) -> Result<T, String> {
        T::from_ssz_bytes(&case.ssz_bytes("object"))
            .map_err(|err| format!("body decode failed: {err:?}"))
    }
    Ok(match case.fork {
        ForkName::Capella => SignedBeaconBlock::Capella(capella::SignedBeaconBlock {
            message: capella::BeaconBlock {
                slot: 0,
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body: body(case)?,
            },
            signature: Default::default(),
        }),
        ForkName::Deneb => SignedBeaconBlock::Deneb(deneb::SignedBeaconBlock {
            message: deneb::BeaconBlock {
                slot: 0,
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body: body(case)?,
            },
            signature: Default::default(),
        }),
        ForkName::Electra => SignedBeaconBlock::Electra(electra_block(Root::ZERO, body(case)?)),
        ForkName::Fulu => SignedBeaconBlock::Fulu(electra_block(Root::ZERO, body(case)?)),
        ForkName::Gloas => SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
            message: gloas::BeaconBlock {
                body: body(case)?,
                ..Default::default()
            },
            signature: Default::default(),
        }),
        ForkName::Heze => SignedBeaconBlock::Heze(heze::SignedBeaconBlock {
            message: heze::BeaconBlock {
                body: body(case)?,
                ..Default::default()
            },
            signature: Default::default(),
        }),
        ForkName::Phase0 | ForkName::Altair | ForkName::Bellatrix => {
            return Err(format!("{} proves nothing about execution", case.fork));
        }
        ForkName::Pq => pq_is_not_a_fixture_fork("light_client"),
        ForkName::Lean => lean_is_not_a_fixture_fork("light_client"),
    })
}

/// An electra or fulu block at slot 0, unsigned.
fn electra_block(state_root: Root, body: electra::BeaconBlockBody) -> electra::SignedBeaconBlock {
    electra::SignedBeaconBlock {
        message: electra::BeaconBlock {
            slot: 0,
            proposer_index: 0,
            parent_root: Root::ZERO,
            state_root,
            body,
        },
        signature: Default::default(),
    }
}

// ---------------------------------------------------------------------------
// update_ranking
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct RankingMeta {
    updates_count: usize,
}

/// Every pair, not only neighbours: the order the fixture lists is total, so a
/// ranking that is not transitive cannot pass.
fn update_ranking(case: &Case) -> Result<(), String> {
    let meta: RankingMeta = case.yaml("meta");
    let updates = (0..meta.updates_count)
        .map(|index| {
            LightClientUpdate::from_ssz(case.fork, &case.ssz_bytes_indexed("updates", index))
                .map_err(|err| format!("update {index} does not decode: {err:?}"))
        })
        .collect::<Result<Vec<_>, _>>()?;

    for (better, left) in updates.iter().enumerate() {
        for (worse, right) in updates.iter().enumerate().skip(better) {
            let expected = worse != better;
            if light_client::is_better_update(left, right) != expected {
                return Err(format!(
                    "is_better_update(updates[{better}], updates[{worse}]) is not {expected}"
                ));
            }
            if light_client::is_better_update(right, left) {
                return Err(format!(
                    "updates[{worse}] ranked above updates[{better}], which is listed before it"
                ));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// sync
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct SyncMeta {
    genesis_validators_root: Root,
    trusted_block_root: Root,
    #[serde(deserialize_with = "hex_array::deserialize")]
    bootstrap_fork_digest: ForkDigest,
    #[serde(deserialize_with = "hex_array::deserialize")]
    store_fork_version: Version,
}

/// One item of `steps.yaml`: exactly one of these is set.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncStep {
    process_update: Option<ProcessUpdate>,
    force_update: Option<ForceUpdate>,
    upgrade_store: Option<UpgradeStore>,
}

#[derive(serde::Deserialize)]
struct ProcessUpdate {
    #[serde(deserialize_with = "hex_array::deserialize")]
    update_fork_digest: ForkDigest,
    update: String,
    current_slot: Slot,
    checks: StoreChecks,
}

#[derive(serde::Deserialize)]
struct ForceUpdate {
    current_slot: Slot,
    checks: StoreChecks,
}

#[derive(serde::Deserialize)]
struct UpgradeStore {
    #[serde(deserialize_with = "hex_array::deserialize")]
    store_fork_version: Version,
    checks: StoreChecks,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreChecks {
    finalized_header: HeaderChecks,
    optimistic_header: HeaderChecks,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderChecks {
    slot: Slot,
    beacon_root: Root,
    /// From capella on, going by the store's fork rather than the header's.
    execution_root: Option<Root>,
}

impl StoreChecks {
    fn check(&self, store: &LightClientStore, config: &Config) -> Result<(), String> {
        for (name, expected, header) in [
            (
                "finalized_header",
                &self.finalized_header,
                &store.finalized_header,
            ),
            (
                "optimistic_header",
                &self.optimistic_header,
                &store.optimistic_header,
            ),
        ] {
            let beacon = header.beacon();
            check_eq(&format!("{name}.slot"), beacon.slot, expected.slot)?;
            check_eq(
                &format!("{name}.beacon_root"),
                beacon.hash_tree_root(),
                expected.beacon_root,
            )?;
            let execution_root = (store.schema() >= ForkName::Capella)
                .then(|| light_client::get_lc_execution_root(header, config));
            check_eq(
                &format!("{name}.execution_root"),
                execution_root,
                expected.execution_root,
            )?;
        }
        Ok(())
    }
}

fn sync(case: &Case) -> Result<(), String> {
    let config = case_config(case);
    let meta: SyncMeta = case.yaml("meta");
    let genesis_validators_root = meta.genesis_validators_root;
    let mut store_fork = fork_of_version(&config, meta.store_fork_version)?;

    let bootstrap_fork =
        fork_of_digest(&config, genesis_validators_root, meta.bootstrap_fork_digest)?;
    let bootstrap = LightClientBootstrap::from_ssz(bootstrap_fork, &case.ssz_bytes("bootstrap"))
        .map_err(|err| format!("the bootstrap does not decode: {err:?}"))?;
    let bootstrap = light_client::upgrade_light_client_data(bootstrap, store_fork, &config)
        .map_err(|err| format!("upgrading the bootstrap: {err}"))?;
    let mut store =
        light_client::initialize_light_client_store(meta.trusted_block_root, &bootstrap, &config)
            .map_err(|err| format!("initialize_light_client_store: {err}"))?;

    let steps: Vec<SyncStep> = case.yaml("steps");
    for (index, step) in steps.into_iter().enumerate() {
        let checks = match step {
            SyncStep {
                process_update: Some(step),
                force_update: None,
                upgrade_store: None,
            } => {
                let fork =
                    fork_of_digest(&config, genesis_validators_root, step.update_fork_digest)?;
                let update = LightClientUpdate::from_ssz(fork, &case.ssz_bytes(&step.update))
                    .map_err(|err| format!("step {index}: the update does not decode: {err:?}"))?;
                let update = light_client::upgrade_light_client_data(update, store_fork, &config)
                    .map_err(|err| format!("step {index}: upgrading the update: {err}"))?;
                light_client::process_light_client_update(
                    &mut store,
                    &update,
                    step.current_slot,
                    genesis_validators_root,
                    &config,
                )
                .map_err(|err| format!("step {index}: process_light_client_update: {err}"))?;
                step.checks
            }
            SyncStep {
                process_update: None,
                force_update: Some(step),
                upgrade_store: None,
            } => {
                light_client::process_light_client_store_force_update(
                    &mut store,
                    step.current_slot,
                )
                .map_err(|err| format!("step {index}: force update: {err}"))?;
                step.checks
            }
            SyncStep {
                process_update: None,
                force_update: None,
                upgrade_store: Some(step),
            } => {
                store_fork = fork_of_version(&config, step.store_fork_version)?;
                store = light_client::upgrade_light_client_store(store, store_fork, &config)
                    .map_err(|err| format!("step {index}: upgrading the store: {err}"))?;
                step.checks
            }
            _ => return Err(format!("step {index} is not exactly one kind of step")),
        };
        checks
            .check(&store, &config)
            .map_err(|err| format!("after step {index}: {err}"))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// data_collection
// ---------------------------------------------------------------------------

/// One item of `steps.yaml`: exactly one of these is set.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectionStep {
    new_block: Option<ForkedFile>,
    new_head: Option<NewHead>,
}

/// An object in a file of its own, and the digest it would travel under.
#[derive(serde::Deserialize)]
struct ForkedFile {
    #[serde(deserialize_with = "hex_array::deserialize")]
    fork_digest: ForkDigest,
    data: String,
}

#[derive(serde::Deserialize)]
struct NewHead {
    head_block_root: Root,
    checks: CollectionChecks,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectionChecks {
    latest_finalized_checkpoint: ExpectedCheckpoint,
    bootstraps: Vec<ExpectedBootstrap>,
    best_updates: Vec<ExpectedBestUpdate>,
    latest_finality_update: Option<ForkedFile>,
    latest_optimistic_update: Option<ForkedFile>,
}

#[derive(serde::Deserialize)]
struct ExpectedCheckpoint {
    epoch: Epoch,
    root: Root,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedBootstrap {
    block_root: Root,
    bootstrap: Option<ForkedFile>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedBestUpdate {
    period: u64,
    update: Option<ForkedFile>,
}

/// An imported block, and the light client data of the branch it ends.
struct Imported {
    block: SignedBeaconBlock,
    /// The block's immediate post-state, holding its own root in
    /// `latest_block_header` as the node's stored states do.
    state: BeaconState,
    /// The best update signed on this branch in the block's own sync committee
    /// period.
    best_update: Option<LightClientUpdate>,
    /// The last slot on this branch whose sync aggregate had a participant.
    latest_signature_slot: Slot,
}

/// A full node's light client data, collected as the specification's reference
/// does in `helpers/light_client_data_collection.py`: an update's ranking is
/// kept per branch as blocks arrive, and a head change picks out the new
/// branch's.
struct Collector {
    config: Config,
    caches: OwnedBlockCaches,
    genesis_validators_root: Root,
    genesis_root: Root,
    blocks: HashMap<Root, Imported>,
    finalized: Checkpoint,
    finalized_slot: Slot,
    bootstraps: BTreeMap<Root, LightClientBootstrap>,
    /// Every block a step so far has listed a bootstrap for.
    listed_bootstraps: BTreeSet<Root>,
    best_updates: BTreeMap<u64, LightClientUpdate>,
    /// What the latest finality and optimistic updates are both taken from.
    latest: Option<LightClientUpdate>,
}

impl Collector {
    fn new(case: &Case) -> Result<Self, String> {
        let state = BeaconState::from_ssz(case.fork, &case.ssz_bytes("initial_state"))
            .map_err(|err| format!("the initial state does not decode: {err:?}"))?;
        check_eq("the initial state's slot", state.slot(), GENESIS_SLOT)?;
        let genesis_validators_root = state.genesis_validators_root();
        let finalized = state.finalized_checkpoint();
        let block = genesis_block(&state)?;
        let genesis_root = block.message_hash_tree_root();
        let bootstrap = light_client::create_light_client_bootstrap(&state, &block)
            .map_err(|err| format!("the genesis bootstrap: {err}"))?;

        let genesis = Imported {
            block,
            state,
            best_update: None,
            latest_signature_slot: GENESIS_SLOT,
        };
        Ok(Self {
            config: case_config(case),
            caches: OwnedBlockCaches::default(),
            genesis_validators_root,
            genesis_root,
            blocks: HashMap::from([(genesis_root, genesis)]),
            finalized,
            finalized_slot: GENESIS_SLOT,
            bootstraps: BTreeMap::from([(genesis_root, bootstrap)]),
            listed_bootstraps: BTreeSet::new(),
            best_updates: BTreeMap::new(),
            latest: None,
        })
    }

    fn imported(&self, root: Root) -> Result<&Imported, String> {
        self.blocks
            .get(&root)
            .ok_or_else(|| format!("block {root:?} was never imported"))
    }

    /// The last block at or before `slot` on the branch ending in `root`.
    fn ancestor(&self, root: Root, slot: Slot) -> Result<Root, String> {
        let mut root = root;
        loop {
            let block = &self.imported(root)?.block;
            if block.slot() <= slot {
                return Ok(root);
            }
            root = block.parent_root();
        }
    }

    /// The update `block`, with post-state `state`, makes about its parent.
    fn update(
        &self,
        state: &BeaconState,
        block: &SignedBeaconBlock,
    ) -> Result<LightClientUpdate, String> {
        let attested = self.imported(block.parent_root())?;
        let finalized_root = attested.state.finalized_checkpoint().root;
        let finalized = if finalized_root.is_zero() {
            self.genesis_root
        } else {
            finalized_root
        };
        light_client::create_light_client_update(
            state,
            block,
            &attested.state,
            &attested.block,
            Some(&self.imported(finalized)?.block),
            &self.config,
        )
        .map_err(|err| format!("create_light_client_update at {}: {err}", block.slot()))
    }

    fn import(&mut self, block: SignedBeaconBlock) -> Result<(), String> {
        let parent = self.imported(block.parent_root())?;
        let mut state = parent.state.clone();
        stf::state_transition(
            &mut state,
            &block,
            true,
            &self.config,
            &ExecutionEngine::valid(),
            self.caches.caches(),
        )
        .map_err(|err| format!("block at {} rejected: {err:?}", block.slot()))?;
        state.latest_block_header_mut().state_root = block.state_root();

        let period = light_client::compute_sync_committee_period_at_slot;
        let same_period = period(parent.block.slot()) == period(block.slot());
        let mut best_update = parent.best_update.clone().filter(|_| same_period);
        let signed = block.sync_aggregate().is_some_and(|aggregate| {
            aggregate.sync_committee_bits.count_ones() as u64 >= MIN_SYNC_COMMITTEE_PARTICIPANTS
        });
        let latest_signature_slot = if signed {
            block.slot()
        } else {
            parent.latest_signature_slot
        };
        if signed && same_period {
            let update = self.update(&state, &block)?;
            if best_update
                .as_ref()
                .is_none_or(|best| light_client::is_better_update(&update, best))
            {
                best_update = Some(update);
            }
        }

        let root = block.message_hash_tree_root();
        self.blocks.insert(
            root,
            Imported {
                block,
                state,
                best_update,
                latest_signature_slot,
            },
        );
        Ok(())
    }

    fn set_head(&mut self, head: Root) -> Result<(), String> {
        self.collect_best_updates(head)?;
        self.latest = self.latest_update(head)?;
        // After the updates, whose range starts at the previous finalized slot.
        self.finalize(head)
    }

    /// Replaces the best update of every period not finalized yet with the new
    /// head's branch's.
    fn collect_best_updates(&mut self, head: Root) -> Result<(), String> {
        let period = light_client::compute_sync_committee_period_at_slot;
        let first = period(self.finalized_slot);
        let last = period(self.imported(head)?.block.slot());
        let mut root = head;
        for period in (first..=last).rev() {
            let next_start =
                compute_start_slot_at_epoch((period + 1) * epochs_per_sync_committee_period());
            root = self.ancestor(root, next_start - 1)?;
            let imported = self.imported(root)?;
            if imported.block.slot() < self.finalized_slot {
                break;
            }
            match imported.best_update.clone() {
                Some(update) => self.best_updates.insert(period, update),
                None => self.best_updates.remove(&period),
            };
        }
        Ok(())
    }

    /// The update of the last block on the head's branch that anybody signed,
    /// unless the finalized block is already past it.
    fn latest_update(&self, head: Root) -> Result<Option<LightClientUpdate>, String> {
        let signature_slot = self.imported(head)?.latest_signature_slot;
        if signature_slot <= self.finalized_slot {
            return Ok(None);
        }
        let signature = self.imported(self.ancestor(head, signature_slot)?)?;
        let attested = self.imported(signature.block.parent_root())?;
        if attested.block.slot() < self.finalized_slot {
            return Ok(None);
        }
        self.update(&signature.state, &signature.block).map(Some)
    }

    /// Follows the head's finalized checkpoint, making a bootstrap for each
    /// newly finalized block that is the last one before some epoch's start.
    ///
    /// A later epoch moves the checkpoint even when it names the block already
    /// finalized, as genesis is for every epoch a chain's first blocks skip
    /// (v1.7.0-beta.6's `select_new_head`).
    fn finalize(&mut self, head: Root) -> Result<(), String> {
        let checkpoint = self.imported(head)?.state.finalized_checkpoint();
        if checkpoint.epoch <= self.finalized.epoch {
            return Ok(());
        }
        let finalized_slot = self.imported(checkpoint.root)?.block.slot();
        if finalized_slot <= self.finalized_slot {
            self.finalized = checkpoint;
            return Ok(());
        }

        let mut root = checkpoint.root;
        let mut boundary = None;
        loop {
            let imported = self.imported(root)?;
            let slot = imported.block.slot();
            if slot <= self.finalized_slot {
                break;
            }
            // The first epoch starting at or after the block.
            let epoch = compute_epoch_at_slot(slot + slots_per_epoch() - 1);
            let parent_root = imported.block.parent_root();
            if boundary != Some(epoch) {
                boundary = Some(epoch);
                let bootstrap =
                    light_client::create_light_client_bootstrap(&imported.state, &imported.block)
                        .map_err(|err| format!("the bootstrap at {slot}: {err}"))?;
                self.bootstraps.insert(root, bootstrap);
            }
            root = parent_root;
        }
        self.finalized = checkpoint;
        self.finalized_slot = finalized_slot;
        Ok(())
    }

    /// Checks one object against its file, and against the digest it would
    /// travel under, which is that of its attested slot.
    fn check_object(
        &self,
        case: &Case,
        what: &str,
        actual: Option<(ForkName, Slot, Vec<u8>)>,
        expected: Option<&ForkedFile>,
    ) -> Result<(), String> {
        let (fork, slot, bytes, expected) = match (actual, expected) {
            (None, None) => return Ok(()),
            (Some((fork, slot, bytes)), Some(expected)) => (fork, slot, bytes, expected),
            (actual, _) => {
                return Err(format!(
                    "{what} is {}, and the fixture says otherwise",
                    if actual.is_some() {
                        "available"
                    } else {
                        "not available"
                    }
                ));
            }
        };
        let digest = compute_fork_digest(
            &self.config,
            self.genesis_validators_root,
            compute_epoch_at_slot(slot),
        );
        check_eq(&format!("{what}'s digest"), digest, expected.fork_digest)?;
        check_eq(
            &format!("{what}'s fork"),
            fork,
            fork_of_digest(&self.config, self.genesis_validators_root, digest)?,
        )?;
        if bytes != case.ssz_bytes(&expected.data) {
            return Err(format!("{what} is not {}", expected.data));
        }
        Ok(())
    }

    fn check(&mut self, case: &Case, checks: &CollectionChecks) -> Result<(), String> {
        let expected = &checks.latest_finalized_checkpoint;
        check_eq(
            "the finalized checkpoint",
            (self.finalized.epoch, self.finalized.root),
            (expected.epoch, expected.root),
        )?;

        // Against every step so far, not this one alone. The reference collector
        // advances a finalized block's stored state in place when the block is
        // the last before a sync committee period whose first slot is empty, and
        // from then on lists that block under a root no block has, with no
        // bootstrap. The bootstrap it listed until then is still right.
        self.listed_bootstraps.extend(
            checks
                .bootstraps
                .iter()
                .filter(|expected| expected.bootstrap.is_some())
                .map(|expected| expected.block_root),
        );
        if let Some(root) = self
            .bootstraps
            .keys()
            .find(|root| !self.listed_bootstraps.contains(root))
        {
            return Err(format!("no step has listed a bootstrap for {root:?}"));
        }
        for expected in &checks.bootstraps {
            let actual = self.bootstraps.get(&expected.block_root).map(|bootstrap| {
                (
                    bootstrap.fork_name(),
                    bootstrap.header().beacon().slot,
                    bootstrap.to_ssz(),
                )
            });
            self.check_object(
                case,
                &format!("the bootstrap of {:?}", expected.block_root),
                actual,
                expected.bootstrap.as_ref(),
            )?;
        }

        check_eq(
            "the number of periods with a best update",
            self.best_updates.len(),
            checks
                .best_updates
                .iter()
                .filter(|expected| expected.update.is_some())
                .count(),
        )?;
        for expected in &checks.best_updates {
            let actual = self.best_updates.get(&expected.period).map(|update| {
                (
                    update.fork_name(),
                    update.attested_beacon().slot,
                    update.to_ssz(),
                )
            });
            self.check_object(
                case,
                &format!("the best update of period {}", expected.period),
                actual,
                expected.update.as_ref(),
            )?;
        }

        let finality_update = self.latest.as_ref().map(|update| {
            let finality = light_client::create_light_client_finality_update(update);
            (
                finality.fork_name(),
                update.attested_beacon().slot,
                finality.to_ssz(),
            )
        });
        self.check_object(
            case,
            "the latest finality update",
            finality_update,
            checks.latest_finality_update.as_ref(),
        )?;
        let optimistic_update = self.latest.as_ref().map(|update| {
            let optimistic = light_client::create_light_client_optimistic_update(update);
            (
                optimistic.fork_name(),
                update.attested_beacon().slot,
                optimistic.to_ssz(),
            )
        });
        self.check_object(
            case,
            "the latest optimistic update",
            optimistic_update,
            checks.latest_optimistic_update.as_ref(),
        )
    }
}

/// The block a genesis state's `latest_block_header` summarizes, which no case
/// ships: an empty body, with the state's own bid in gloas's.
fn genesis_block(state: &BeaconState) -> Result<SignedBeaconBlock, String> {
    let state_root = state.hash_tree_root();
    Ok(match state {
        BeaconState::Altair(_) => SignedBeaconBlock::Altair(altair::SignedBeaconBlock {
            message: altair::BeaconBlock {
                slot: 0,
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root,
                body: altair::BeaconBlockBody::default(),
            },
            signature: Default::default(),
        }),
        BeaconState::Bellatrix(_) => SignedBeaconBlock::Bellatrix(bellatrix::SignedBeaconBlock {
            message: bellatrix::BeaconBlock {
                slot: 0,
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root,
                body: bellatrix::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        }),
        BeaconState::Capella(_) => SignedBeaconBlock::Capella(capella::SignedBeaconBlock {
            message: capella::BeaconBlock {
                slot: 0,
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root,
                body: capella::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        }),
        BeaconState::Deneb(_) => SignedBeaconBlock::Deneb(deneb::SignedBeaconBlock {
            message: deneb::BeaconBlock {
                slot: 0,
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root,
                body: deneb::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        }),
        BeaconState::Electra(_) => {
            SignedBeaconBlock::Electra(electra_block(state_root, electra::BeaconBlockBody::empty()))
        }
        BeaconState::Fulu(_) => {
            SignedBeaconBlock::Fulu(electra_block(state_root, electra::BeaconBlockBody::empty()))
        }
        BeaconState::Gloas(state) => {
            let mut body = gloas::BeaconBlockBody::empty();
            body.signed_execution_payload_bid.message = state.latest_execution_payload_bid.clone();
            SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
                message: gloas::BeaconBlock {
                    state_root,
                    body,
                    ..Default::default()
                },
                signature: Default::default(),
            })
        }
        BeaconState::Heze(state) => {
            let mut body = heze::BeaconBlockBody::empty();
            body.signed_execution_payload_bid.message = state.latest_execution_payload_bid.clone();
            SignedBeaconBlock::Heze(heze::SignedBeaconBlock {
                message: heze::BeaconBlock {
                    state_root,
                    body,
                    ..Default::default()
                },
                signature: Default::default(),
            })
        }
        BeaconState::Phase0(_) => return Err("phase0 has no light client data".to_string()),
        BeaconState::Pq(_) => pq_is_not_a_fixture_fork("light_client"),
        BeaconState::Lean(_) => lean_is_not_a_fixture_fork("light_client"),
    })
}

fn data_collection(case: &Case) -> Result<(), String> {
    let mut collector = Collector::new(case)?;
    let steps: Vec<CollectionStep> = case.yaml("steps");
    for (index, step) in steps.into_iter().enumerate() {
        match step {
            CollectionStep {
                new_block: Some(file),
                new_head: None,
            } => {
                let fork = fork_of_digest(
                    &collector.config,
                    collector.genesis_validators_root,
                    file.fork_digest,
                )?;
                let block = SignedBeaconBlock::from_ssz(fork, &case.ssz_bytes(&file.data))
                    .map_err(|err| format!("step {index}: the block does not decode: {err:?}"))?;
                collector.import(block)
            }
            CollectionStep {
                new_block: None,
                new_head: Some(head),
            } => collector
                .set_head(head.head_block_root)
                .and_then(|()| collector.check(case, &head.checks)),
            _ => Err("not exactly one kind of step".to_string()),
        }
        .map_err(|err| format!("step {index}: {err}"))?;
    }
    Ok(())
}
