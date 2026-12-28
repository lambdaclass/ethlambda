//! `ethlambda beacon`: the wire parameters derived from a resolved network.
//!
//! What a network *is* (its config, genesis values and bootnodes) lives in
//! `crate::network`: a built-in chain's embedded files, or a directory on
//! disk. This module derives what a node needs before it can put itself on the
//! wire, the same way for every network. The order matters, because the fork
//! digest depends on the epoch, which depends on genesis time:
//!
//! ```text
//! genesis_validators_root, genesis_time          (crate::network::NetworkSource::genesis)
//!   └─► epoch = (now - genesis_time) / (seconds_per_slot * SLOTS_PER_EPOCH)
//!       └─► fork_digest = compute_fork_digest(config, gvr, epoch)
//!           └─► gossip topics, ENR eth2 entry, discv5 admission
//! ```
//!
//! `crate::run_node` builds the swarm, for both chains, from what
//! [`wire_params`] returns.
//!
//! The two genesis values used to come from a Beacon API's
//! `/eth/v1/beacon/genesis`, which made `--checkpoint-sync-url` mandatory on
//! `beacon` and made startup fail whenever every configured provider was down.
//! They are properties of the chain, not of a provider, so they are now carried
//! by the network itself and `beacon` boots with no network configuration at
//! all. `node`'s checkpoint sync is untouched: a lean node fetches a
//! *finalized* anchor, which genuinely has no local source.

use ethlambda_network_api::AttachedValidators;
use ethlambda_p2p::beacon::fork_schedule::ForkSchedule;
use ethlambda_p2p::beacon::swarm::BeaconWireConfig;
use ethlambda_state_transition::beacon::das;
use ethlambda_storage::{CustodyRecord, Store};
use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::constants;
use ethlambda_types::beacon::containers::BeaconState;
use ethlambda_types::beacon::preset;
use ethlambda_types::beacon::primitives::{Epoch, ForkDigest, Root, Slot};
use ethlambda_types::enr::EnrForkId;
use ethlambda_types::time::unix_now_ms;
use tracing::{debug, info, warn};

use crate::cli::History;

/// The epoch containing wall-clock second `now`.
///
/// Before genesis this is 0 rather than an error: a node started early should
/// pick the genesis fork's topics and wait, not refuse to boot.
pub fn epoch_at(config: &Config, genesis_time: u64, now: u64) -> Epoch {
    now.saturating_sub(genesis_time) / (config.seconds_per_slot * preset::slots_per_epoch())
}

/// The wall-clock second `epoch` begins at.
pub fn time_at_epoch(config: &Config, genesis_time: u64, epoch: Epoch) -> u64 {
    genesis_time + epoch * config.seconds_per_slot * preset::slots_per_epoch()
}

/// The `eth2` ENR entry for this chain at this epoch, from the same schedule
/// the running node follows, so the record it starts with and the one it would
/// switch to name the same boundaries.
pub fn enr_fork_id(config: &Config, genesis_validators_root: Root, epoch: Epoch) -> EnrForkId {
    ForkSchedule::new(config, genesis_validators_root).enr_fork_id(epoch)
}

/// Ethereum mainnet's genesis `BeaconState`, SSZ-encoded: a test fixture.
///
/// This is `metadata/genesis.ssz` from `eth-clients/mainnet` byte for byte;
/// [`the_fixture_state_is_eth_clients_file`] pins its SHA-256. The binary does
/// not carry it: a built-in network never anchors at genesis, so the node
/// needs only the two values `crate::network::built_in` holds as constants.
/// Tests keep it because it is a real phase0 state, which is what every test
/// that builds a network directory, upgrades a state through the forks or
/// checks those constants needs.
#[cfg(test)]
static MAINNET_GENESIS_SSZ: &[u8] =
    include_bytes!("../tests/fixtures/networks/mainnet/genesis.ssz");

/// The two genesis fields the fork digest is derived from.
#[derive(Debug, Clone, Copy)]
pub struct Genesis {
    pub genesis_time: u64,
    pub genesis_validators_root: Root,
}

impl Genesis {
    /// Read the pair off a genesis state.
    pub fn of(state: &BeaconState) -> Self {
        Self {
            genesis_time: state.genesis_time(),
            genesis_validators_root: state.genesis_validators_root(),
        }
    }
}

/// Decode the mainnet genesis fixture.
///
/// The fork is `Phase0` because this is *genesis*, not the current head: the
/// state predates altair by definition, whatever fork the chain is on now.
/// A process running the minimal preset fails here: the minimal
/// preset shortens the state's fixed-size vectors, so mainnet's encoding no
/// longer fits the container.
#[cfg(test)]
pub fn mainnet_genesis_state() -> eyre::Result<BeaconState> {
    use ethlambda_types::beacon::fork::ForkName;
    use eyre::WrapErr as _;

    BeaconState::from_ssz(ForkName::Phase0, MAINNET_GENESIS_SSZ)
        .wrap_err("the mainnet genesis fixture did not decode as a phase0 BeaconState")
}

/// The genesis pair read off the mainnet fixture, for the checkpoint-sync
/// tests that only want these two fields rather than a whole `NetworkSource`.
#[cfg(test)]
pub fn mainnet_genesis() -> eyre::Result<Genesis> {
    Ok(Genesis::of(&mainnet_genesis_state()?))
}

/// The mainnet wire parameters [`wire_params`] derives.
///
/// The node key, the ports, the HTTP server and the bootnode list are not here:
/// they are the same on either chain, so `crate::run_node` owns them.
pub struct BeaconWireParams {
    /// The beacon half of the swarm configuration: the fork digest every topic
    /// name is keyed on, plus the schedule and genesis time gossip decode needs
    /// once the node is running.
    pub wire: BeaconWireConfig,
    /// The `eth2` ENR entry: published in this node's record, and compared
    /// against every record discv5 turns up.
    pub fork_id: EnrForkId,
    /// The `nfd` ENR entry, for the same epoch as `fork_id`, or `None` on a
    /// chain that schedules no fulu.
    pub next_fork_digest: Option<ForkDigest>,
}

/// Run `load`, one of `kzg`'s two trusted setup loads, in the background.
///
/// It takes seconds of CPU, and left to the first use it falls on the first
/// columns to verify, which a node that just started is waiting on to import.
/// A use that comes before the load is done waits for the rest of it.
///
/// A thread of its own rather than `spawn_blocking`: the runtime waits for its
/// blocking tasks when it shuts down, and a start that fails meanwhile should
/// exit at once.
pub fn load_kzg_in_background(load: fn()) {
    let _ = std::thread::Builder::new()
        .name("kzg-setup".to_string())
        .spawn(move || {
            let start = std::time::Instant::now();
            load();
            debug!(elapsed = ?start.elapsed(), "Loaded a KZG trusted setup");
        })
        .inspect_err(|err| warn!(%err, "Loading the KZG trusted setup on first use instead"));
}

/// The custody a beacon node starts with: how many custody groups it
/// advertises (the ENR's `cgc` and `MetaData` v3) and holds (their
/// `sampling_size`), and the first slot from which its data directory holds
/// every column of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartupCustody {
    pub group_count: u64,
    pub since_slot: Slot,
}

impl StartupCustody {
    /// What the data directory records about this start's custody set: the
    /// groups it holds (the sampling size, not the advertised count) and
    /// since when. The next start compares against it to tell whether its
    /// set grew.
    ///
    /// Written by `run_node` only once the start can no longer fail before the
    /// chain actor imports a block, not by [`startup_custody`]: a start that
    /// failed on a later step (a bad JWT path, a port in use) never held the
    /// set, and recording it would move the next start's
    /// `earliest_available_slot` for good.
    pub fn record(&self) -> CustodyRecord {
        CustodyRecord {
            group_count: das::sampling_size(self.group_count),
            since_slot: self.since_slot,
        }
    }
}

/// Settle the custody this start runs with, from `--custody-group-count` and
/// what `store`'s directory recorded. Writes nothing: see
/// [`StartupCustody::record`].
///
/// The count is the larger of the flag and the highest count the attached
/// validators have ever required (fulu `validator.md`, "Validator custody"),
/// which the p2p layer records once an epoch and this applies: a requirement
/// past what a running node holds waits for the next start. The recorded
/// requirement is the validators' alone, so the flag stays the operator's own
/// floor, lowered or raised freely above it.
///
/// The slot is [`custody_since_slot`]'s. When the set grew, it is the slot
/// after the highest block the directory holds, not after the head: a stored
/// block on a branch that is not the head's was imported with the old set's
/// columns only, and may become canonical after the restart.
pub fn startup_custody(store: &Store, flag: u64) -> StartupCustody {
    let required = store.validator_custody_count();
    let group_count = flag
        .max(required.unwrap_or(0))
        .min(constants::NUMBER_OF_CUSTODY_GROUPS);
    if group_count > flag {
        info!(
            custody_group_count = group_count,
            flag,
            "Custodying the most custody groups the attached validators have required, above \
             --custody-group-count"
        );
    }

    let held = das::sampling_size(group_count);
    let anchor_slot = store.anchor_slot();
    // Every stored block has a `LiveChain` row until finalization prunes it,
    // and the head is never below the finalized block, so this is the
    // highest block the directory holds.
    let highest_stored = store
        .max_live_chain_slot()
        .expect("live chain scan")
        .max(store.beacon_head().map(|(head_slot, _)| head_slot));
    let next_slot = highest_stored.map_or(anchor_slot, |slot| slot + 1);
    let previous = store.custody_record();
    let since_slot = custody_since_slot(previous, held, anchor_slot, next_slot);
    if let Some(previous) = previous
        && held > previous.group_count
    {
        info!(
            previous_groups = previous.group_count,
            groups = held,
            since_slot,
            "The custody set grew since the last start. The new groups' columns are held from \
             this slot on, and Status reports it as earliest_available_slot (nothing backfills \
             the older ones)"
        );
    }

    StartupCustody {
        group_count,
        since_slot,
    }
}

/// Apply `--history` to `store`, and say once what will be kept: pruning is on
/// by default, and an upgrade is what first turns it on for a directory that
/// has kept every block so far.
///
/// Call it before the store is cloned into any actor.
pub fn set_block_history(store: &mut Store, history: History) {
    let prune = history == History::Prune;
    store.set_prunes_block_history(prune);
    if !prune {
        info!("Keeping every beacon block and execution payload envelope (--history archive)");
        return;
    }
    let config = store.config();
    // The wall clock's slot, not the store's: that one still reads whatever
    // time the last run stopped at.
    let since_genesis_ms = unix_now_ms().saturating_sub(config.genesis_time_ms());
    let current_slot = since_genesis_ms / config.slot_duration_ms;
    let epoch = current_slot / preset::slots_per_epoch();
    info!(
        window_epochs = config.compute_min_epochs_for_block_requests(epoch),
        below_slot = config.block_history_cutoff(current_slot),
        "Finalized beacon blocks and execution payload envelopes older than the window peers may \
         ask for are deleted; run with --history archive to keep them"
    );
}

/// The first slot from which a directory holds every column of `held`
/// custody groups.
///
/// - No record: a fresh directory, or one written before the record existed.
///   Either way the set is taken as held from the anchor on, which is what
///   the node assumed before it kept a record.
/// - More groups than recorded: the new groups' columns are held only for
///   blocks imported from now on, so from `next_slot` (the slot after the
///   highest stored block; range sync and the availability check fetch and
///   require the whole new set for every block past it), and never earlier
///   than the record's own slot: a directory whose stored blocks reach no
///   further than that slot (a restart before anything new was imported)
///   still holds nothing complete below it.
/// - As many or fewer: the record's slot stands. Fewer groups are a subset of
///   the recorded ones, since a larger count extends the same selection.
pub fn custody_since_slot(
    previous: Option<CustodyRecord>,
    held: u64,
    anchor_slot: Slot,
    next_slot: Slot,
) -> Slot {
    match previous {
        None => anchor_slot,
        Some(record) if held > record.group_count => record.since_slot.max(next_slot),
        Some(record) => record.since_slot,
    }
}

/// The discv5 node id for this process's node key bytes.
///
/// A thin pass-through, kept as its own function so `run_node`'s exact
/// composition — resolve the key, derive the id, feed it to [`wire_params`] —
/// is unit-testable here; `run_node` itself needs a live swarm to drive and a
/// test cannot call it directly.
pub fn beacon_node_id(node_key: &[u8]) -> eyre::Result<[u8; 32]> {
    Ok(ethlambda_p2p::discovery::enr::node_id_from_secret_key(
        node_key,
    )?)
}

/// Derive a resolved network's wire parameters.
///
/// This is the whole of what startup needs before it can build a swarm, and it
/// touches no network: every value here is a function of `source` (a built-in
/// network or a loaded directory), the wall clock, and `node_id`, which the
/// caller must have derived via [`beacon_node_id`], since a peer computes our
/// custody set off the identity we publish. The anchor state itself belongs to
/// the anchor-and-follow work, and must be checked against the genesis values
/// used here when it lands.
///
/// `custody` is [`startup_custody`]'s answer, and `attached_validators` the
/// set the Beacon API records validator clients' validators into, which the
/// p2p layer reads for validator custody.
pub fn wire_params(
    source: &crate::network::NetworkSource,
    node_id: [u8; 32],
    custody: StartupCustody,
    attached_validators: AttachedValidators,
) -> eyre::Result<BeaconWireParams> {
    let custody_group_count = custody.group_count;
    let chain = source.config().clone();
    let genesis = source.genesis();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock is after the unix epoch")
        .as_secs();
    let epoch = epoch_at(&chain, genesis.genesis_time, now);
    let fork = chain.fork_at_epoch(epoch);
    let fork_id = enr_fork_id(&chain, genesis.genesis_validators_root, epoch);
    let digest_hex = hex::encode(fork_id.fork_digest);

    info!(
        network = %source.name(),
        genesis_time = genesis.genesis_time,
        genesis_validators_root = %format!("0x{}", hex::encode(genesis.genesis_validators_root.0)),
        epoch,
        fork = fork.as_str(),
        fork_digest = %digest_hex,
        "Derived the wire parameters for this network"
    );
    ethlambda_p2p::metrics::set_beacon_fork_digest(&digest_hex);

    // The digest moves at every fork and blob-schedule boundary, and the p2p
    // actor follows it without a restart (`ethlambda_p2p::beacon::transition`):
    // the next digest's topics are joined ahead of the boundary, the switch
    // happens at it, and the old topics are left after it, per
    // `SUBSCRIBE_LEAD_EPOCHS` and `UNSUBSCRIBE_LAG_EPOCHS`. Say what is coming.
    //
    // A fork the node does not follow keeps its own warning: crossing its
    // digest works like any other, but the node stops tracking the chain
    // there regardless. No fork is in that state today, since gloas is
    // followed, so the warning is the guard for the next one.
    let schedule = ForkSchedule::new(&chain, genesis.genesis_validators_root);
    match schedule.next_boundary_after(epoch) {
        Some(next) if !next.fork.is_followed() => warn!(
            boundary_epoch = next.activation_epoch,
            boundary_unix_time = time_at_epoch(&chain, genesis.genesis_time, next.activation_epoch),
            fork = next.fork.as_str(),
            fork_digest = %hex::encode(next.digest),
            "The fork digest changes at this boundary and the node will switch topics, but this \
             build cannot follow the fork itself"
        ),
        Some(next) => info!(
            boundary_epoch = next.activation_epoch,
            boundary_unix_time = time_at_epoch(&chain, genesis.genesis_time, next.activation_epoch),
            fork = next.fork.as_str(),
            fork_digest = %hex::encode(next.digest),
            "The fork digest changes at this boundary; the node will cross it without a restart"
        ),
        None => info!("No fork or blob-schedule boundary is scheduled"),
    }
    // The `nfd` entry at the epoch `fork_id` is for, so the record discovery
    // builds at startup carries both entries the running node serves, and its
    // first fork-schedule pass has nothing to re-sign.
    let next_fork_digest = schedule.enr_next_fork_digest(epoch);

    // The node id is the discv5 one, so what this node custodies here is what
    // any peer computes for it from its ENR. It stays the same across restarts
    // because the node key does: `--node-key`, or the key `resolve_node_key`
    // stored in the data directory beside the columns it custodies.
    //
    // `sampling_size` is the larger of the advertised count and
    // `SAMPLES_PER_SLOT`, so the default advertisement still custodies
    // `SAMPLES_PER_SLOT` columns and the two only converge once
    // `--custody-group-count` is raised past that floor.
    let sampling = ethlambda_state_transition::beacon::das::sampling_size(custody_group_count);
    let custody_columns =
        ethlambda_state_transition::beacon::das::custody_columns(node_id, sampling)
            .expect("the sampling size is within NUMBER_OF_CUSTODY_GROUPS");
    info!(
        custody_group_count,
        sampling,
        columns = ?custody_columns,
        "Custodying data columns"
    );

    // The same node id again: `p2p-interface.md` makes this a public function
    // of the node id so that a peer can compute what this node should be
    // listening to from its ENR alone. Computed at the current epoch and then kept for the process's
    // lifetime; see `subnets`'s module documentation for why this does not
    // rotate.
    let attestation_subnets =
        ethlambda_p2p::beacon::subnets::compute_subscribed_subnets(node_id, epoch, &chain)
            .map_err(|err| eyre::eyre!("computing the attestation subnet backbone: {err:?}"))?;
    info!(
        subnets_per_node = chain.subnets_per_node,
        subnets = ?attestation_subnets,
        "Backboning attestation subnets"
    );

    // Say plainly what the node does about sync committees, so a running node
    // never implies more than it does: its subnets are joined only when a
    // validator client asks, and `syncnets` advertises exactly those.
    info!(
        "Advertising cgc={custody_group_count}; sync committee subnets are joined only on a \
         validator client's request"
    );

    Ok(BeaconWireParams {
        wire: BeaconWireConfig {
            fork_digest: fork_id.fork_digest,
            fork,
            config: chain,
            genesis_time: genesis.genesis_time,
            genesis_validators_root: genesis.genesis_validators_root,
            custody_columns,
            custody_group_count,
            custody_since_slot: custody.since_slot,
            attached_validators,
            attestation_subnets,
        },
        fork_id,
        next_fork_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethlambda_types::beacon::constants::{CUSTODY_REQUIREMENT, FAR_FUTURE_EPOCH};
    use ethlambda_types::beacon::fork::ForkName;

    /// Mainnet's genesis, 2020-12-01 12:00:23 UTC.
    const MAINNET_GENESIS_TIME: u64 = 1_606_824_023;

    /// The custody of a fresh directory started at the default count.
    fn fresh_custody() -> StartupCustody {
        StartupCustody {
            group_count: CUSTODY_REQUIREMENT,
            since_slot: 0,
        }
    }

    /// A beacon store anchored at `anchor_slot`, with no block inserted, so
    /// it has no head: [`startup_custody`] then counts from the anchor until
    /// a block is stored.
    fn store_anchored_at(anchor_slot: Slot) -> Store {
        Store::init_beacon(
            std::sync::Arc::new(ethlambda_storage::backend::InMemoryBackend::new()),
            MAINNET_GENESIS_TIME,
            Config::mainnet(),
            Root::ZERO,
            ethlambda_types::checkpoint::Checkpoint::default(),
            anchor_slot,
        )
    }

    #[test]
    fn a_directory_without_a_custody_record_has_held_its_set_from_the_anchor() {
        assert_eq!(custody_since_slot(None, 8, 100, 500), 100);
    }

    #[test]
    fn a_grown_custody_set_is_held_from_the_slot_after_the_highest_block() {
        let previous = CustodyRecord {
            group_count: 8,
            since_slot: 100,
        };
        assert_eq!(custody_since_slot(Some(previous), 32, 100, 500), 500);
    }

    /// A set grown again over a record whose slot is past every stored block
    /// (the previous growth was recorded, then the node restarted before it
    /// imported anything) keeps that slot: the floor never moves back.
    #[test]
    fn a_grown_custody_set_never_moves_its_slot_back() {
        let previous = CustodyRecord {
            group_count: 8,
            since_slot: 700,
        };
        assert_eq!(custody_since_slot(Some(previous), 32, 100, 500), 700);
    }

    #[test]
    fn an_unchanged_or_smaller_custody_set_keeps_its_slot() {
        let previous = CustodyRecord {
            group_count: 32,
            since_slot: 300,
        };
        assert_eq!(custody_since_slot(Some(previous), 32, 100, 500), 300);
        assert_eq!(custody_since_slot(Some(previous), 8, 100, 500), 300);
    }

    /// Store a block at `slot` that is not the head (the store's head names
    /// the zero root, which has no block): a branch the fork choice did not
    /// pick, as far as [`startup_custody`] can tell.
    fn store_block_at(store: &mut Store, slot: Slot) {
        use ethlambda_types::beacon::containers::{SignedBeaconBlock, phase0};
        use ethlambda_types::beacon::primitives::Bytes32;

        let block = SignedBeaconBlock::Phase0(phase0::SignedBeaconBlock {
            message: phase0::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body: phase0::BeaconBlockBody {
                    randao_reveal: Default::default(),
                    eth1_data: Default::default(),
                    graffiti: Bytes32::ZERO,
                    proposer_slashings: Default::default(),
                    attester_slashings: Default::default(),
                    attestations: Default::default(),
                    deposits: Default::default(),
                    voluntary_exits: Default::default(),
                },
            },
            signature: Default::default(),
        });
        let root = block.message_hash_tree_root();
        store
            .insert_signed_block(root, block)
            .expect("insert block");
    }

    /// The count a start runs with is the larger of the flag and the recorded
    /// requirement, and the record it leaves (written once the start is
    /// committed, which this test does by hand) is what the next start
    /// compares against.
    #[test]
    fn startup_applies_the_recorded_validator_custody_count() {
        let mut store = store_anchored_at(64);

        // Fresh directory, default flag: the flag's count, held since the
        // anchor, and recorded at its sampling size.
        let first = startup_custody(&store, CUSTODY_REQUIREMENT);
        assert_eq!(
            first,
            StartupCustody {
                group_count: CUSTODY_REQUIREMENT,
                since_slot: 64,
            }
        );
        // Settling the custody writes nothing.
        assert_eq!(store.custody_record(), None);
        assert_eq!(
            first.record(),
            CustodyRecord {
                group_count: das::sampling_size(CUSTODY_REQUIREMENT),
                since_slot: 64,
            }
        );
        store.set_custody_record(first.record());

        // A block is stored above the anchor while the old set is held.
        store_block_at(&mut store, 80);

        // Validators required 8: the count rises, but 8 groups were already
        // held (the sampling size of 4), so the slot does not move.
        store.raise_validator_custody_count(8);
        let second = startup_custody(&store, CUSTODY_REQUIREMENT);
        assert_eq!(second.group_count, 8);
        assert_eq!(second.since_slot, 64);
        store.set_custody_record(second.record());

        // Validators required 64: more groups than held, so they are held
        // from the slot after the highest stored block, which is not the
        // head's (there is no head here).
        store.raise_validator_custody_count(64);
        let third = startup_custody(&store, CUSTODY_REQUIREMENT);
        assert_eq!(third.group_count, 64);
        assert_eq!(third.since_slot, 81);
        store.set_custody_record(third.record());
        assert_eq!(
            store.custody_record(),
            Some(CustodyRecord {
                group_count: 64,
                since_slot: 81,
            })
        );

        // A flag above the requirement wins.
        store_block_at(&mut store, 90);
        let fourth = startup_custody(&store, 128);
        assert_eq!(fourth.group_count, 128);
        assert_eq!(fourth.since_slot, 91);

        // That start failed before recording its custody, so the next one
        // still compares against the 64 groups held since slot 81.
        let fifth = startup_custody(&store, CUSTODY_REQUIREMENT);
        assert_eq!(fifth.group_count, 64);
        assert_eq!(fifth.since_slot, 81);
    }

    fn mainnet_gvr() -> Root {
        Root::from_slice(
            &hex::decode("4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95")
                .expect("valid hex"),
        )
    }

    /// The fixture is eth-clients' state, unmodified.
    ///
    /// Every mainnet value below is read out of this file, and so is the check
    /// on the built-in mainnet constants, so replacing it silently would make
    /// those tests agree with the wrong chain. Re-derive with:
    ///
    /// ```text
    /// shasum -a 256 bin/ethlambda/tests/fixtures/networks/mainnet/genesis.ssz
    /// ```
    #[test]
    fn the_fixture_state_is_eth_clients_file() {
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(MAINNET_GENESIS_SSZ);
        assert_eq!(
            hex::encode(digest),
            "bbdf6fa5ffd6ead8ca6714c60a17d14d48ccaabbb18622b8485f88b58633d620"
        );
    }

    /// The fixture decodes, and is the state mainnet started from.
    #[test]
    fn the_fixture_is_mainnets_genesis() {
        let state = mainnet_genesis_state().expect("the fixture decodes");
        assert_eq!(state.fork_name(), ForkName::Phase0);
        // Genesis, not a later anchor: slot 0, and `genesis_validators_root`
        // already populated, which is what makes the field readable here.
        assert_eq!(state.slot(), 0);
        assert_eq!(state.genesis_time(), MAINNET_GENESIS_TIME);
        assert_eq!(state.genesis_validators_root(), mainnet_gvr());

        let genesis = mainnet_genesis().expect("the pair is read off that state");
        assert_eq!(genesis.genesis_time, MAINNET_GENESIS_TIME);
        assert_eq!(genesis.genesis_validators_root, mainnet_gvr());
    }

    /// The fast path in [`BeaconState::slot_from_ssz`] reads a byte offset
    /// rather than the container, so pin it against a genuine encoded mainnet
    /// state. The slot is moved off zero first: at zero an offset landing in
    /// the `fork` field that follows would read zero too and pass.
    #[test]
    fn the_state_slot_offset_matches_a_real_encoded_state() {
        let mut state = mainnet_genesis_state().expect("the fixture decodes");
        *state.slot_mut() = 12_345;

        let bytes = state.to_ssz();

        assert_eq!(BeaconState::slot_from_ssz(&bytes).unwrap(), 12_345);
    }

    /// Startup derives every wire parameter without touching the network.
    ///
    /// The point of the change: this used to require a reachable Beacon API, so
    /// a test could not call it at all.
    #[test]
    fn the_wire_parameters_are_derived_offline() {
        let source = crate::network::NetworkSource::built_in_mainnet().unwrap();
        let params = wire_params(
            &source,
            [0x11; 32],
            fresh_custody(),
            AttachedValidators::default(),
        )
        .expect("no network is needed");
        assert_eq!(params.wire.genesis_time, MAINNET_GENESIS_TIME);
        // The digest is whatever fork the wall clock lands in, so it is not
        // pinned here; that it agrees with the ENR entry is the invariant.
        assert_eq!(params.wire.fork_digest, params.fork_id.fork_digest);
        // Mainnet schedules fulu, so `nfd` is derived too, at the same epoch:
        // the digest `eth2`'s `next_fork_epoch` points at, or the zero digest
        // with no boundary ahead.
        let schedule = ForkSchedule::new(&params.wire.config, mainnet_gvr());
        let next = params.fork_id.next_fork_epoch;
        let pointed_at = if next == FAR_FUTURE_EPOCH {
            [0; 4]
        } else {
            schedule.digest_at(next)
        };
        assert_eq!(params.next_fork_digest, Some(pointed_at));
        // The fork is whichever one the wall clock lands in too (fulu until
        // gloas's epoch 505600, then gloas), so it is not pinned either: it is
        // the fork the schedule files under the wire's own digest.
        let entry = schedule
            .entries()
            .iter()
            .find(|entry| entry.digest == params.wire.fork_digest)
            .expect("the wire's digest is on the schedule");
        assert_eq!(params.wire.fork, entry.fork);
    }

    /// Two node ids sampling the same size select different columns: this is
    /// what makes the network's total custody wide rather than every node
    /// serving the same slice.
    #[test]
    fn the_custody_columns_are_a_function_of_the_node_id() {
        let sampling = ethlambda_state_transition::beacon::das::sampling_size(
            ethlambda_types::beacon::constants::CUSTODY_REQUIREMENT,
        );

        let source = crate::network::NetworkSource::built_in_mainnet().unwrap();

        let a = wire_params(
            &source,
            [0x11; 32],
            fresh_custody(),
            AttachedValidators::default(),
        )
        .expect("no network is needed");
        assert_eq!(a.wire.custody_columns.len(), sampling as usize);

        let b = wire_params(
            &source,
            [0x22; 32],
            fresh_custody(),
            AttachedValidators::default(),
        )
        .expect("no network is needed");
        assert_ne!(a.wire.custody_columns, b.wire.custody_columns);
    }

    /// `run_node` cannot be driven from a test, but its two-line composition
    /// (resolve the key, derive the id, feed it to `wire_params`) can be, via
    /// `beacon_node_id`.
    #[test]
    fn beacon_node_id_feeds_wire_params_a_valid_identity() {
        let node_id = beacon_node_id(&[0x33; 32]).expect("a well-formed key");
        let source = crate::network::NetworkSource::built_in_mainnet().unwrap();
        let params = wire_params(
            &source,
            node_id,
            fresh_custody(),
            AttachedValidators::default(),
        )
        .expect("no network is needed");
        let sampling = ethlambda_state_transition::beacon::das::sampling_size(
            ethlambda_types::beacon::constants::CUSTODY_REQUIREMENT,
        );
        assert_eq!(params.wire.custody_columns.len(), sampling as usize);
    }

    #[test]
    fn the_epoch_is_read_off_the_wall_clock() {
        let config = Config::mainnet();
        assert_eq!(
            epoch_at(&config, MAINNET_GENESIS_TIME, MAINNET_GENESIS_TIME),
            0
        );
        // One epoch is SLOTS_PER_EPOCH slots of seconds_per_slot each.
        let one_epoch = config.seconds_per_slot * preset::slots_per_epoch();
        assert_eq!(
            epoch_at(
                &config,
                MAINNET_GENESIS_TIME,
                MAINNET_GENESIS_TIME + one_epoch
            ),
            1
        );
        assert_eq!(
            epoch_at(
                &config,
                MAINNET_GENESIS_TIME,
                MAINNET_GENESIS_TIME + one_epoch - 1
            ),
            0
        );
    }

    #[test]
    fn a_clock_before_genesis_reports_epoch_zero_rather_than_underflowing() {
        let config = Config::mainnet();
        assert_eq!(epoch_at(&config, MAINNET_GENESIS_TIME, 0), 0);
    }

    #[test]
    fn epoch_and_time_are_inverses() {
        let config = Config::mainnet();
        for epoch in [0u64, 1, 411_392, 419_072] {
            let at = time_at_epoch(&config, MAINNET_GENESIS_TIME, epoch);
            assert_eq!(epoch_at(&config, MAINNET_GENESIS_TIME, at), epoch);
        }
    }

    #[test]
    fn the_enr_fork_id_carries_the_computed_digest() {
        let config = Config::mainnet();
        let fork_id = enr_fork_id(&config, mainnet_gvr(), 419_072);
        assert_eq!(fork_id.fork_digest, [0x8c, 0x9f, 0x62, 0xfe]);
        // Past the last blob-schedule entry, gloas is next.
        assert_eq!(fork_id.next_fork_epoch, 505_600);
        assert_eq!(fork_id.next_fork_version, config.gloas_fork_version);

        // Nothing is scheduled past gloas.
        let fork_id = enr_fork_id(&config, mainnet_gvr(), 505_600);
        assert_eq!(fork_id.next_fork_epoch, FAR_FUTURE_EPOCH);
        assert_eq!(fork_id.next_fork_version, config.gloas_fork_version);
    }

    #[test]
    fn a_pending_boundary_is_advertised() {
        let config = Config::mainnet();
        let fork_id = enr_fork_id(&config, mainnet_gvr(), 411_392);
        assert_eq!(fork_id.next_fork_epoch, 412_672);
        // A blob-parameter-only fork keeps fulu's version: it moves the digest
        // without introducing a new fork version, which is EIP-7892's point.
        assert_eq!(fork_id.next_fork_version, config.fulu_fork_version);
    }

    /// The regression that matters: mainnet's wire parameters must not move
    /// now that its config comes from the embedded `config.yaml` and its
    /// genesis values from constants, instead of from `Config::mainnet()` and
    /// a decoded genesis state.
    #[test]
    fn the_built_in_network_derives_what_it_always_did() {
        let source = crate::network::NetworkSource::built_in_mainnet().unwrap();
        assert_eq!(source.config(), &Config::mainnet());

        let genesis = source.genesis();
        let fixture = mainnet_genesis().unwrap();
        assert_eq!(genesis.genesis_time, fixture.genesis_time);
        assert_eq!(
            genesis.genesis_validators_root,
            fixture.genesis_validators_root
        );
    }

    #[test]
    fn a_loaded_directory_supplies_its_own_config() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::copy(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/networks/devnet/config.yaml"),
            dir.path().join("config.yaml"),
        )
        .unwrap();
        let state = mainnet_genesis_state().unwrap();
        std::fs::write(dir.path().join("genesis.ssz"), state.to_ssz()).unwrap();

        let loaded = crate::network::dir::NetworkDir::load(dir.path()).unwrap();
        let source = crate::network::NetworkSource::Loaded(Box::new(loaded));
        assert_eq!(source.config().seconds_per_slot, 6);
        assert_eq!(source.config().deposit_chain_id, 3_151_908);
        // The genesis state written above is mainnet's, so this is its time.
        assert_eq!(source.genesis().genesis_time, 1_606_824_023);
    }
}
