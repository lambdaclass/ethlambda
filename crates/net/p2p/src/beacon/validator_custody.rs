//! Fulu validator custody (`validator.md`, "Validator custody") on a running
//! node.
//!
//! A node with validators attached custodies
//! `get_validators_custody_requirement` groups: one per 32 ETH of their total
//! effective balance, at least `VALIDATOR_CUSTODY_REQUIREMENT` (8) and at most
//! every group. When that balance falls the node keeps its highest count,
//! across restarts too.
//!
//! Once an epoch, [`refresh`] reads the validators a validator client has
//! named to the Beacon API ([`AttachedValidators`]) and hands them to a
//! blocking task ([`compute`]). The task computes their requirement from the
//! latest finalized state's effective balances, as the specification says,
//! and records the highest count ever required in the data directory
//! (`Store::raise_validator_custody_count`). The finalized state, not the
//! head's: the record never falls, so a raise read off a branch that is later
//! reorged out would stay for good. The balances come from the fork choice's
//! snapshot for the finalized checkpoint when it still holds one, which it
//! usually does, since it keeps the last few epoch boundaries; only otherwise
//! is the state read, and it is the state that snapshot is built from: the
//! checkpoint's state at its epoch's first slot (`checkpoint_state`), not the
//! checkpoint block's own post-state, which is an epoch earlier when that slot
//! was empty and so may hold other effective balances. Reading one view for
//! the snapshot and another without it would make the recorded count, which
//! never falls, depend on what happened to be cached. The work is off the
//! actor because that read may rebuild a mainnet state from disk and run an
//! epoch transition, which would stall it; the outcome comes back through the
//! actor's mailbox ([`finish`]).
//! Startup custodies and advertises the larger of `--custody-group-count` and
//! that recorded count.
//!
//! What a run can change without a restart is the *advertised* count, and
//! only up to what the node already custodies. The custody set is fixed at
//! startup: the gossip subscriptions, the chain actor's availability check,
//! req/resp serving and the Beacon API all hold a copy of it. It is
//! `sampling_size` of the startup count, so it covers at least
//! `SAMPLES_PER_SLOT` (8) groups, which is exactly what one attached validator
//! requires: a node started at the default `CUSTODY_REQUIREMENT` (4) already
//! holds what a small validator set needs, and only says so later. Raising
//! `MetaData`'s `custody_group_count` to it claims nothing the node does not
//! store and serve. A requirement past the custodied set is recorded and
//! warned about; the next start applies it.
//!
//! The ENR's `cgc` follows `MetaData`'s count ([`publish_enr_custody`]), so a
//! peer that reads only the record, as one picking custodians to dial does,
//! reads the custody group count `MetaData` advertises. That is not every group
//! held here: a default start advertises 4 and holds 8, and the count rises
//! towards the held set only when the attached validators require it. `cgc`
//! moves with the raise itself, as fulu's `validator.md` asks: the actor
//! publishes it as soon as a run's outcome is applied
//! (`ValidatorCustodyComputed`). Each slot's check publishes it again, which
//! edits nothing while the two agree and tries an edit that failed once more.
//! The record never overstates this node's custody, since the count only rises.

use ethlambda_network_api::AttachedValidators;
use ethlambda_state_transition::beacon::{das, fork_choice};
use ethlambda_storage::Store;
use ethlambda_types::ShortRoot;
use ethlambda_types::beacon::containers::{BeaconState, Checkpoint};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::fork_choice::JustifiedBalances;
use ethlambda_types::beacon::primitives::{Epoch, ValidatorIndex};
use ethlambda_types::time::unix_now_ms;
use spawned_concurrency::tasks::Context;
use tracing::{debug, info, warn};

use super::BeaconWire;
use super::transition::epoch_at_ms;
use crate::discovery::dial::save_served_enr;
use crate::{P2PServer, Wire, p2p_protocol};

/// The validator-custody state the p2p layer keeps between runs.
#[derive(Debug, Clone)]
pub struct ValidatorCustody {
    /// The validators a validator client has named: written by the Beacon
    /// API, read here once an epoch.
    pub attached: AttachedValidators,
    /// How many custody groups' columns this node holds: `sampling_size` of
    /// its startup count, the size of [`BeaconWire::custody_columns`]'s set.
    /// The most a runtime raise may advertise.
    pub custodied_group_count: u64,
    /// The epoch of the last completed run.
    last_run: Option<Epoch>,
    /// The epoch of the run whose blocking task has not reported back yet, so
    /// a slot tick before it does cannot start a second one.
    in_flight: Option<Epoch>,
    /// The highest count a restart warning has named, so a requirement past
    /// the custodied set is warned about once per rise rather than every
    /// epoch.
    warned: u64,
}

impl ValidatorCustody {
    pub fn new(attached: AttachedValidators, custodied_group_count: u64) -> Self {
        Self {
            attached,
            custodied_group_count,
            last_run: None,
            in_flight: None,
            warned: 0,
        }
    }
}

/// What a run's blocking task concluded, handed back to the actor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CustodyRun {
    /// The attached validators require `required` groups, and `highest` is
    /// the record after it (never lower than `required`).
    Required { required: u64, highest: u64 },
    /// No validator is attached: no requirement, and nothing recorded. An
    /// attached index the finalized state's registry does not hold yet still
    /// requires the floor.
    NoneAttached,
    /// The finalized state could not be read. The run is retried at the next
    /// slot.
    Unavailable,
}

/// What one run concluded from the highest count attached validators have
/// required.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Decision {
    /// The count to advertise from now on, when it rises.
    pub(crate) advertise: Option<u64>,
    /// The required count, when it exceeds what this node custodies: only a
    /// restart applies it.
    pub(crate) needs_restart: Option<u64>,
}

/// The pure half of [`apply`]: `advertised` is the count `MetaData` carries
/// now, `custodied` the groups this node holds, `highest_required` the
/// recorded maximum requirement.
///
/// The advertised count only rises, and never past `custodied`.
pub(crate) fn decide(advertised: u64, custodied: u64, highest_required: u64) -> Decision {
    let reachable = highest_required.min(custodied);
    Decision {
        advertise: (reachable > advertised).then_some(reachable),
        needs_restart: (highest_required > custodied).then_some(highest_required),
    }
}

/// Act on `highest_required`: raise the advertised count as far as the
/// custodied set allows, bumping the `MetaData` sequence number (recorded in
/// `store`) so peers re-read it, and warn when a restart is needed for the
/// rest.
pub(crate) fn apply(wire: &mut BeaconWire, store: &Store, highest_required: u64) -> Decision {
    let custodied = wire.validator_custody.custodied_group_count;
    let decision = decide(wire.custody_group_count, custodied, highest_required);
    if let Some(count) = decision.advertise {
        info!(
            previous = wire.custody_group_count,
            custody_group_count = count,
            "Advertising a higher custody group count for the attached validators; the ENR's cgc \
             follows"
        );
        wire.custody_group_count = count;
        wire.bump_metadata_seq_number(store);
    }
    if let Some(count) = decision.needs_restart
        && count > wire.validator_custody.warned
    {
        warn!(
            required = count,
            custodied,
            "The attached validators require more custody groups than this node custodies. \
             The count is saved in the data directory; restart the node to custody and advertise it"
        );
        wire.validator_custody.warned = count;
    }
    decision
}

/// Serve the custody group count `MetaData` advertises as the ENR's `cgc`
/// entry, the one count this node may claim: `MetaData`'s never exceeds the
/// groups held here ([`decide`]), however many the validators require.
///
/// Called as soon as a run's outcome is applied, so a raise is served with it,
/// and again at every slot's check, so an edit that failed is tried once more
/// a slot later; the writer editing nothing while the two agree is what keeps
/// the record's `seq` still. An edited record is saved at once, as a fork
/// boundary's is, so a node stopped before the next dial tick still restarts
/// above the record peers hold. Only then: a save that failed is left to the
/// dial ticks, which space their retries. Nothing to do without discovery,
/// which has no record.
pub(crate) fn publish_enr_custody(server: &P2PServer) {
    let (Some(wire), Some(discovery)) = (server.wire.beacon(), &server.discovery) else {
        return;
    };
    let writer = discovery.local_enr_writer();
    if writer.publish_custody_group_count(wire.custody_group_count) {
        save_served_enr(server);
    }
}

/// The slot's check: serve in the ENR a raise its run's completion could not
/// ([`publish_enr_custody`]), then start the once-an-epoch run unless the wall
/// clock's epoch already had one or one is in flight.
///
/// With no validator attached there is nothing to run, and the epoch is left
/// unrun: the requirement applies to a node with at least one validator
/// attached, so a plain follower is never raised to
/// `VALIDATOR_CUSTODY_REQUIREMENT`, and a validator client that attaches later
/// in the epoch (after a node's first slot tick, say) is counted at the next
/// slot's check rather than an epoch later. Otherwise the state read and the
/// computation go to a blocking task ([`compute`]), which sends what it
/// concluded back as `ValidatorCustodyComputed`; [`finish`] acts on it.
pub(crate) fn refresh(server: &mut P2PServer, ctx: &Context<P2PServer>) {
    publish_enr_custody(server);
    let Wire::Beacon(wire) = &mut server.wire else {
        return;
    };
    let epoch = epoch_at_ms(&wire.config, wire.genesis_time, unix_now_ms());
    let custody = &mut wire.validator_custody;
    if custody.last_run == Some(epoch) || custody.in_flight.is_some() {
        return;
    }

    let attached = custody.attached.at(epoch);
    if attached.is_empty() {
        return;
    }

    custody.in_flight = Some(epoch);
    let store = server.store.clone();
    let finalized = store.beacon_finalized_checkpoint();
    let back = ctx.clone();
    tokio::task::spawn_blocking(move || {
        // A panic would otherwise never report back, leaving `in_flight` set
        // and every later epoch unrun until a restart.
        let computed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            compute(&store, finalized, &attached)
        }));
        let run = computed.unwrap_or_else(|_| {
            warn!(
                epoch,
                "Validator custody run panicked; trying again next slot"
            );
            CustodyRun::Unavailable
        });
        let message = p2p_protocol::ValidatorCustodyComputed { epoch, run };
        let _ = back
            .send(message)
            .inspect_err(|err| warn!(%err, "Failed to report a validator custody run"));
    });
}

/// A run's blocking half: the attached validators' effective balances at
/// `finalized`, from the fork choice's balances snapshot for it when one is
/// cached ([`conclude_from_balances`]), else from the state that snapshot is
/// built from ([`conclude`]). From PQ on always from the state: the snapshot
/// then weighs the core alone.
///
/// That state is `checkpoint_state`'s: the checkpoint block's post-state
/// advanced to the first slot of the checkpoint's epoch. When that slot was
/// empty, the block's own post-state is still in the epoch before, ahead of
/// the epoch transition that updates effective balances, so reading it here
/// would give a different requirement than the snapshot for the same
/// checkpoint, and which one got recorded would depend on the cache.
///
/// Reading the state may rebuild it from disk and run that epoch transition,
/// which is why this is never called on the actor. A missing state, or a
/// transition that fails, is [`CustodyRun::Unavailable`]; a storage error
/// panics inside `checkpoint_state`, which [`refresh`] reports as unavailable
/// too.
pub(crate) fn compute(
    store: &Store,
    finalized: Checkpoint,
    attached: &[ValidatorIndex],
) -> CustodyRun {
    let config = store.config();
    // From PQ on the snapshot holds the core's balances and zero for everyone
    // else, since the core alone weighs in fork choice. Custody is owed for
    // every attached validator's balance, its seat in the attesting set or
    // not, so it is read from the registry.
    let weighs_the_core_alone = finalized.epoch >= config.fork_epoch(ForkName::Pq);
    if !weighs_the_core_alone && let Some(balances) = store.justified_balances(&finalized) {
        return conclude_from_balances(store, &balances, attached);
    }
    match fork_choice::checkpoint_state(store, &finalized, &config) {
        Ok(state) => conclude(store, &state, attached),
        Err(err) => {
            debug!(
                finalized_epoch = finalized.epoch,
                finalized_root = %ShortRoot(&finalized.root.0),
                %err,
                "Cannot read the finalized checkpoint's state for validator custody"
            );
            CustodyRun::Unavailable
        }
    }
}

/// The attached validators' requirement off `state`, recorded in `store`
/// when there is one.
pub(crate) fn conclude(
    store: &Store,
    state: &BeaconState,
    attached: &[ValidatorIndex],
) -> CustodyRun {
    let config = store.config();
    let required = das::get_validators_custody_requirement(state, attached, &config);
    record(store, required)
}

/// [`conclude`] off the fork choice's balances snapshot for the finalized
/// checkpoint: the same effective balances, without a state. An index the
/// checkpoint's registry did not hold adds no balance, as the state's would
/// not, and still counts as attached.
pub(crate) fn conclude_from_balances(
    store: &Store,
    balances: &JustifiedBalances,
    attached: &[ValidatorIndex],
) -> CustodyRun {
    let known = attached.iter().filter(|&&index| {
        usize::try_from(index).is_ok_and(|index| index < balances.validator_count())
    });
    let total = known.fold(0u64, |total, &index| {
        total.saturating_add(balances.effective_balance(index))
    });
    let config = store.config();
    let required =
        (!attached.is_empty()).then(|| das::validators_custody_requirement(total, &config));
    record(store, required)
}

/// Record a requirement, when there is one, as the highest yet.
fn record(store: &Store, required: Option<u64>) -> CustodyRun {
    match required {
        Some(required) => CustodyRun::Required {
            required,
            highest: store.raise_validator_custody_count(required),
        },
        None => CustodyRun::NoneAttached,
    }
}

/// Act on what the run for `epoch` concluded: the actor's half.
///
/// `Unavailable` leaves the epoch unrun, so the next slot's check starts it
/// again; the other two complete it.
pub(crate) fn finish(wire: &mut BeaconWire, store: &Store, epoch: Epoch, run: CustodyRun) {
    let custody = &mut wire.validator_custody;
    custody.in_flight = None;
    match run {
        CustodyRun::Required { required, highest } => {
            custody.last_run = Some(epoch);
            debug!(
                epoch,
                required, highest, "Computed the attached validators' custody requirement"
            );
            apply(wire, store, highest);
        }
        CustodyRun::NoneAttached => {
            custody.last_run = Some(epoch);
            debug!(epoch, "No validator is attached");
        }
        CustodyRun::Unavailable => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::fork::ForkName;
    use ethlambda_types::beacon::primitives::Root;

    use ethrex_p2p::types::NodeRecord;
    use ethrex_rlp::decode::RLPDecode as _;

    use crate::beacon::{fork_schedule, topics};
    use crate::discovery::enr::{CGC_ENR_KEY, EnrForkId};
    use crate::discovery::{DiscoverySpawnConfig, SpawnedDiscovery, spawn_discovery};

    fn wire(custody_group_count: u64) -> BeaconWire {
        let wire = BeaconWire {
            fork_digest: [0x8c, 0x9f, 0x62, 0xfe],
            fork: ForkName::Fulu,
            schedule: fork_schedule::ForkSchedule::new(&Config::mainnet(), Root::ZERO),
            topics: topics::BeaconTopics::new([0x8c, 0x9f, 0x62, 0xfe], &[], &[]),
            window_topics: Vec::new(),
            config: Config::mainnet(),
            genesis_time: 1_606_824_023,
            genesis_validators_root: Root::ZERO,
            metadata_seq_number: 0,
            metadata: Default::default(),
            custody_columns: Vec::new(),
            custody_group_count,
            custody_since_slot: 0,
            validator_custody: ValidatorCustody::new(
                AttachedValidators::default(),
                das::sampling_size(custody_group_count),
            ),
            attestation_subnets: Vec::new(),
            sync_committee_subnets: Default::default(),
        };
        wire.publish_metadata();
        wire
    }

    #[test]
    fn the_advertised_count_rises_up_to_the_custodied_set() {
        // At the default count of 4 the node holds 8 groups, which is all one
        // attached validator requires.
        assert_eq!(
            decide(4, 8, 8),
            Decision {
                advertise: Some(8),
                needs_restart: None,
            }
        );
        // More than it holds: advertise what it holds, restart for the rest.
        assert_eq!(
            decide(4, 8, 64),
            Decision {
                advertise: Some(8),
                needs_restart: Some(64),
            }
        );
        // Already advertising all it holds: only the restart is left.
        assert_eq!(
            decide(8, 8, 128),
            Decision {
                advertise: None,
                needs_restart: Some(128),
            }
        );
    }

    #[test]
    fn the_advertised_count_never_falls() {
        // Started at 32 by the flag, with validators requiring only 8.
        assert_eq!(
            decide(32, 32, 8),
            Decision {
                advertise: None,
                needs_restart: None,
            }
        );
    }

    /// A raise reaches both `MetaData` and the Beacon API's copy of it, under
    /// a new sequence number so a peer that pings sees the change, and the
    /// data directory records that number so a restart starts above it.
    #[test]
    fn a_raise_is_advertised_under_a_new_sequence_number() {
        let store = empty_store();
        let mut wire = wire(4);
        assert_eq!(wire.metadata.get().custody_group_count, 4);

        apply(&mut wire, &store, 8);

        assert_eq!(wire.custody_group_count, 8);
        assert_eq!(wire.metadata_seq_number, 1);
        let published = wire.metadata.get();
        assert_eq!(published.custody_group_count, 8);
        assert_eq!(published.seq_number, 1);
        assert_eq!(store.p2p_metadata_seq_number().expect("reads"), Some(1));
    }

    /// A requirement past the custodied set raises the advertisement only to
    /// the set, and a repeat of the same requirement changes nothing more.
    #[test]
    fn a_raise_past_the_custodied_set_waits_for_a_restart() {
        let store = empty_store();
        let mut wire = wire(4);

        let decision = apply(&mut wire, &store, 128);
        assert_eq!(decision.needs_restart, Some(128));
        assert_eq!(wire.custody_group_count, 8);
        assert_eq!(wire.metadata_seq_number, 1);

        let again = apply(&mut wire, &store, 128);
        assert_eq!(again.advertise, None);
        assert_eq!(wire.metadata_seq_number, 1);
        assert_eq!(wire.validator_custody.warned, 128);
    }

    /// A beacon store with no block or state inserted: the finalized root it
    /// names (the zero root) has no state.
    fn empty_store() -> Store {
        Store::init_beacon(
            std::sync::Arc::new(ethlambda_storage::backend::InMemoryBackend::default()),
            1_606_824_023,
            Config::mainnet(),
            Root::ZERO,
            ethlambda_types::checkpoint::Checkpoint::default(),
            0,
        )
    }

    /// At PQ the fork choice's snapshot weighs the core alone, and reads every
    /// other validator's balance as zero. Custody is owed for an attached
    /// validator's balance whether or not it has a seat in the attesting set,
    /// so a validator outside it counts its full balance, as a core member
    /// does, with the snapshot cached or not.
    #[test]
    fn a_pq_validator_outside_the_attesting_set_counts_its_whole_balance() {
        use ethlambda_state_transition::beacon::pq_test_chain::{self as chain, Signers};
        use ethlambda_types::beacon::preset::{MIN_ACTIVATION_BALANCE, slots_per_epoch};

        // Fewer seats than rich validators, so some of them stay outside.
        let spe = slots_per_epoch();
        let config = chain::config(spe, spe / 2);
        let count = 4 * spe;
        let signers = Signers::new(count as usize, 1, 1);
        // Compounding validators (the even ones) of 320 ETH, ten groups' worth.
        let balance = 10 * MIN_ACTIVATION_BALANCE;
        let rich: Vec<_> = (0..count)
            .step_by(2)
            .map(|index| (index, balance))
            .collect();
        let anchor = chain::genesis(&signers, &config, &rich);
        let outside = |index: &u64| {
            !chain::in_core(&anchor.post, 0, *index) && !chain::in_orbit(&anchor.post, 0, *index)
        };
        let outsider = (0..count).step_by(2).find(outside);
        let outsider = outsider.expect("more validators than seats");
        let member = (0..count)
            .step_by(2)
            .find(|index| chain::in_core(&anchor.post, 0, *index))
            .expect("a core member");

        let store = chain::store(&anchor, &config);
        let finalized = store.beacon_finalized_checkpoint();
        let snapshot =
            fork_choice::justified_balances(&store, &config).expect("the core's balances");
        assert_eq!(snapshot.effective_balance(outsider), 0);
        assert_eq!(snapshot.effective_balance(member), balance);

        let required = |attached: &[ValidatorIndex]| match compute(&store, finalized, attached) {
            CustodyRun::Required { required, .. } => required,
            run => panic!("a requirement: {run:?}"),
        };
        assert_eq!(required(&[outsider]), 10);
        assert_eq!(required(&[member]), 10);
        assert_eq!(required(&[outsider, member]), 20);
    }

    /// The blocking half records the requirement it computes, and the record
    /// keeps the higher of two: a later, lower requirement is answered with
    /// the earlier one.
    #[test]
    fn a_run_records_the_highest_requirement() {
        let store = empty_store();
        let state = ethlambda_state_transition::beacon::helpers::test_state::with_validators(64);

        let ten: Vec<ValidatorIndex> = (0..10).collect();
        assert_eq!(
            conclude(&store, &state, &ten),
            CustodyRun::Required {
                required: 10,
                highest: 10,
            }
        );
        assert_eq!(
            conclude(&store, &state, &[0]),
            CustodyRun::Required {
                required: 8,
                highest: 10,
            }
        );
        assert_eq!(store.validator_custody_count(), Some(10));
    }

    /// Attached validators the finalized state does not hold yet add no
    /// balance, but a node with any validator attached owes the floor
    /// (consensus-specs #5918). Only a run with none attached records nothing.
    #[test]
    fn a_run_with_only_unknown_validators_records_the_floor() {
        let store = empty_store();
        let state = ethlambda_state_transition::beacon::helpers::test_state::with_validators(4);

        assert_eq!(conclude(&store, &state, &[]), CustodyRun::NoneAttached);
        assert_eq!(store.validator_custody_count(), None);

        assert_eq!(
            conclude(&store, &state, &[1_000]),
            CustodyRun::Required {
                required: 8,
                highest: 8,
            }
        );
        assert_eq!(store.validator_custody_count(), Some(8));
    }

    #[test]
    fn a_run_without_a_finalized_state_is_unavailable() {
        let store = empty_store();
        let finalized = store.beacon_finalized_checkpoint();
        assert_eq!(compute(&store, finalized, &[0]), CustodyRun::Unavailable);
    }

    /// With no balances snapshot cached, a run reads the state the snapshot is
    /// built from: the finalized checkpoint's state at its epoch's first slot,
    /// primed here in the state cache with the effective balances an epoch
    /// transition left. Nothing is stored under the checkpoint's root, so a
    /// run reading the checkpoint block's own post-state would find none and
    /// answer `Unavailable`. Once the fork choice has built its snapshot from
    /// that same state, a run reading the snapshot gives the same answer.
    #[test]
    fn a_run_without_the_snapshot_reads_the_checkpoint_state() {
        let store = empty_store();
        let finalized = Checkpoint {
            epoch: 2,
            root: Root::repeat_byte(0x42),
        };
        let mut state =
            ethlambda_state_transition::beacon::helpers::test_state::with_validators(16);
        // Ten validators at 64 ETH: 640 ETH, twenty groups, where the
        // builder's 32 ETH each would give ten.
        for index in 0..10 {
            state.validator_mut(index).unwrap().effective_balance = 64_000_000_000;
        }
        state.apply_pending_mutations();
        let key = ethlambda_storage::CacheKey::CheckpointState {
            epoch: finalized.epoch,
            root: finalized.root,
        };
        store.cache_state(key, std::sync::Arc::new(state));
        let attached: Vec<ValidatorIndex> = (0..10).collect();
        let twenty = CustodyRun::Required {
            required: 20,
            highest: 20,
        };

        assert!(store.justified_balances(&finalized).is_none());
        assert_eq!(compute(&store, finalized, &attached), twenty);

        let config = store.config();
        fork_choice::checkpoint_balances(&store, &finalized, &config).expect("snapshot");
        assert!(store.justified_balances(&finalized).is_some());
        assert_eq!(compute(&store, finalized, &attached), twenty);
    }

    /// With the fork choice's balances snapshot for the finalized checkpoint
    /// cached, a run reads the effective balances off it and needs no state:
    /// ten validators at 32 ETH require ten groups, an index the snapshot's
    /// registry did not hold is skipped, that index alone still requires the
    /// floor, and none attached records nothing.
    #[test]
    fn a_run_reads_the_finalized_balances_snapshot_without_a_state() {
        let store = empty_store();
        let finalized = store.beacon_finalized_checkpoint();
        let validators = 16;
        let total = 32_000_000_000 * validators as u64;
        let balances = JustifiedBalances::new(
            finalized,
            vec![32_000_000_000; validators].into(),
            total,
            vec![32; validators].into(),
            Box::new([]),
            total,
        );
        store.insert_justified_balances(std::sync::Arc::new(balances));

        let attached: Vec<ValidatorIndex> = (0..10).chain([1_000]).collect();
        assert_eq!(
            compute(&store, finalized, &attached),
            CustodyRun::Required {
                required: 10,
                highest: 10,
            }
        );
        assert_eq!(
            compute(&store, finalized, &[1_000]),
            CustodyRun::Required {
                required: 8,
                highest: 10,
            }
        );
        assert_eq!(compute(&store, finalized, &[]), CustodyRun::NoneAttached);
    }

    /// The actor's half: a requirement completes the epoch and raises the
    /// advertisement; an unreadable state leaves the epoch to be run again;
    /// either way the run is no longer in flight.
    #[test]
    fn finishing_a_run_completes_its_epoch_unless_the_state_was_unavailable() {
        let store = empty_store();
        let mut wire = wire(4);

        wire.validator_custody.in_flight = Some(7);
        finish(&mut wire, &store, 7, CustodyRun::Unavailable);
        assert_eq!(wire.validator_custody.in_flight, None);
        assert_eq!(wire.validator_custody.last_run, None);
        assert_eq!(wire.custody_group_count, 4);

        wire.validator_custody.in_flight = Some(7);
        finish(&mut wire, &store, 7, CustodyRun::NoneAttached);
        assert_eq!(wire.validator_custody.in_flight, None);
        assert_eq!(wire.validator_custody.last_run, Some(7));
        assert_eq!(wire.custody_group_count, 4);

        wire.validator_custody.in_flight = Some(8);
        finish(
            &mut wire,
            &store,
            8,
            CustodyRun::Required {
                required: 8,
                highest: 8,
            },
        );
        assert_eq!(wire.validator_custody.in_flight, None);
        assert_eq!(wire.validator_custody.last_run, Some(8));
        assert_eq!(wire.custody_group_count, 8);
        assert_eq!(wire.metadata.get().custody_group_count, 8);
    }

    /// Discovery as a beacon node that custodies `count` groups starts it,
    /// after `previous`.
    async fn discovery_at(
        node_key: &[u8],
        count: u64,
        previous: Option<NodeRecord>,
    ) -> SpawnedDiscovery {
        let config = DiscoverySpawnConfig {
            node_key: node_key.to_vec(),
            bind_ip: std::net::Ipv4Addr::LOCALHOST.into(),
            discovery_port: 0,
            p2p_port: 9001,
            subscription_subnets: Default::default(),
            attestation_committee_count: 64,
            bootnodes: Vec::new(),
            advertise_ip: None,
            target_peers: 0,
            fork_id: EnrForkId::local(),
            next_fork_digest: None,
            custody_group_count: Some(count),
            syncnets: true,
        };
        spawn_discovery(config, 0, previous)
            .await
            .expect("discovery spawns")
    }

    const NODE_KEY: [u8; 32] = [7; 32];

    /// A node started at the default count of 4, so holding 8 groups, whose
    /// discovery serves that count and whose record is saved as a start saves
    /// it.
    async fn server_at_the_default_count() -> P2PServer {
        let config = Config::mainnet();
        let mut server = crate::test_support::unconnected_beacon_server(config, 0).await;
        let wire = server.wire.beacon().expect("beacon wire");
        assert_eq!(wire.custody_group_count, 4);
        assert_eq!(wire.validator_custody.custodied_group_count, 8);
        server.discovery = Some(crate::discovery::dial::DiscoveryState::new(
            discovery_at(&NODE_KEY, 4, None).await,
            libp2p::PeerId::random(),
        ));
        save_served_enr(&server);
        server
    }

    fn served_record(server: &P2PServer) -> NodeRecord {
        let discovery = server.discovery.as_ref().expect("discovery runs");
        discovery.local_enr_writer().served_record()
    }

    fn saved_record(store: &Store) -> Option<NodeRecord> {
        let bytes = store.local_enr().expect("the saved ENR reads")?;
        Some(NodeRecord::decode(&bytes).expect("what was saved decodes"))
    }

    fn cgc_of(record: &NodeRecord) -> Option<u64> {
        record.pairs().extra_int(CGC_ENR_KEY)
    }

    /// A run that found `required` groups needed, applied to the beacon wire
    /// alone, as the completion leaves it when the ENR edit after it failed.
    fn finish_requiring(server: &mut P2PServer, epoch: Epoch, required: u64) {
        let Wire::Beacon(wire) = &mut server.wire else {
            panic!("a beacon wire");
        };
        let run = CustodyRun::Required {
            required,
            highest: required,
        };
        finish(wire, &server.store, epoch, run);
    }

    /// What the actor does when a run that found `required` groups needed
    /// comes back.
    async fn complete_requiring(
        server: &mut P2PServer,
        ctx: &Context<P2PServer>,
        epoch: Epoch,
        required: u64,
    ) {
        let run = CustodyRun::Required {
            required,
            highest: required,
        };
        let computed = p2p_protocol::ValidatorCustodyComputed { epoch, run };
        server
            .handle_validator_custody_computed(computed, ctx)
            .await;
    }

    /// A run's completion serves in the ENR the count it raised `MetaData` to,
    /// under one new `seq`, and saves it, with no slot's check after it. The
    /// same count again edits nothing.
    #[tokio::test]
    async fn a_completed_run_serves_and_saves_its_raise_at_once() {
        let elsewhere = crate::req_resp::handlers::tests::elsewhere().await;
        let ctx = elsewhere.context();
        let mut server = server_at_the_default_count().await;
        let start = served_record(&server);
        assert_eq!(cgc_of(&start), Some(4));

        complete_requiring(&mut server, &ctx, 7, 8).await;
        let raised = served_record(&server);
        assert_eq!(cgc_of(&raised), Some(8));
        assert_eq!(raised.seq, start.seq + 1);
        let advertised = server.wire.beacon().expect("beacon wire").metadata.get();
        assert_eq!(advertised.custody_group_count, 8);
        assert_eq!(
            saved_record(&server.store).map(|saved| (saved.seq, cgc_of(&saved))),
            Some((raised.seq, Some(8)))
        );

        complete_requiring(&mut server, &ctx, 8, 8).await;
        assert_eq!(served_record(&server), raised, "the same count again");
    }

    /// A raise its completion did not get into the ENR is served, and saved,
    /// by the next slot's check, under one new `seq`. No other check touches
    /// the record.
    #[tokio::test]
    async fn a_raise_left_unserved_reaches_the_served_enr_at_the_next_check() {
        let elsewhere = crate::req_resp::handlers::tests::elsewhere().await;
        let ctx = elsewhere.context();
        let mut server = server_at_the_default_count().await;
        let start = served_record(&server);
        assert_eq!(cgc_of(&start), Some(4));

        refresh(&mut server, &ctx);
        assert_eq!(served_record(&server), start, "nothing was raised");

        finish_requiring(&mut server, 7, 8);
        assert_eq!(served_record(&server), start, "the wire alone moved");
        refresh(&mut server, &ctx);
        let raised = served_record(&server);
        assert_eq!(cgc_of(&raised), Some(8));
        assert_eq!(raised.seq, start.seq + 1);
        assert_eq!(
            saved_record(&server.store).map(|saved| (saved.seq, cgc_of(&saved))),
            Some((raised.seq, Some(8)))
        );

        refresh(&mut server, &ctx);
        assert_eq!(served_record(&server), raised, "already served");
    }

    /// The ENR claims only the groups held here, however many are required:
    /// the rest waits for the restart that custodies them.
    #[tokio::test]
    async fn the_served_enr_never_claims_more_than_is_custodied() {
        let elsewhere = crate::req_resp::handlers::tests::elsewhere().await;
        let ctx = elsewhere.context();
        let mut server = server_at_the_default_count().await;
        let start = served_record(&server);

        complete_requiring(&mut server, &ctx, 7, 128).await;
        let raised = served_record(&server);
        assert_eq!(cgc_of(&raised), Some(8));
        assert_eq!(raised.seq, start.seq + 1);
        let custody = &server.wire.beacon().expect("beacon wire").validator_custody;
        assert_eq!(custody.warned, 128, "a restart is still asked for");

        refresh(&mut server, &ctx);
        assert_eq!(served_record(&server), raised);
    }

    /// Without discovery there is no record to move or save, and the raise
    /// still reaches `MetaData`.
    #[tokio::test]
    async fn a_raise_with_discovery_off_reaches_metadata_alone() {
        let elsewhere = crate::req_resp::handlers::tests::elsewhere().await;
        let ctx = elsewhere.context();
        let config = Config::mainnet();
        let mut server = crate::test_support::unconnected_beacon_server(config, 0).await;
        server.discovery = None;

        complete_requiring(&mut server, &ctx, 7, 8).await;
        refresh(&mut server, &ctx);

        let advertised = server.wire.beacon().expect("beacon wire").metadata.get();
        assert_eq!(advertised.custody_group_count, 8);
        assert_eq!(saved_record(&server.store), None);
    }

    /// The whole path on a running actor: a validator client attaches after
    /// startup, one slot's check starts a run off the actor, and the run's
    /// completion has the record saved in the data directory carry the raised
    /// count before the next check is due. A restart from that directory serves
    /// the same count over the last record.
    #[tokio::test]
    async fn a_validator_attached_after_startup_raises_the_saved_enrs_cgc() {
        use spawned_concurrency::tasks::ActorStart as _;

        let server = server_at_the_default_count().await;
        let store = server.store.clone();
        let wire = server.wire.beacon().expect("beacon wire");
        let metadata = wire.metadata.clone();
        let attached = wire.validator_custody.attached.clone();
        let finalized = store.beacon_finalized_checkpoint();
        let total = 32_000_000_000 * 16;
        store.insert_justified_balances(std::sync::Arc::new(JustifiedBalances::new(
            finalized,
            vec![32_000_000_000; 16].into(),
            total,
            vec![32; 16].into(),
            Box::new([]),
            total,
        )));
        let start = saved_record(&store).expect("saved at startup");
        assert_eq!(cgc_of(&start), Some(4));

        // The check schedules the next one a slot later, so a record saved
        // within half a slot was saved by the run's completion.
        let half_a_slot = std::time::Duration::from_millis(wire.config.slot_duration_ms / 2);
        let actor = server.start();
        attached.record([3], Epoch::MAX);
        let check = p2p_protocol::RefreshValidatorCustody;
        actor.context().send(check).expect("the actor runs");
        let raised = tokio::time::timeout(half_a_slot, async {
            loop {
                let saved = saved_record(&store).expect("still saved");
                if saved.seq != start.seq {
                    break saved;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the raise reaches the saved record");
        assert_eq!(cgc_of(&raised), Some(8));
        assert_eq!(raised.seq, start.seq + 1);
        assert!(raised.verify_signature());
        assert_eq!(metadata.get().custody_group_count, 8);

        let recorded = store.validator_custody_count().expect("recorded");
        let restarted = discovery_at(&NODE_KEY, recorded, Some(raised.clone())).await;
        let served = restarted.local_enr_writer.served_record();
        assert_eq!(cgc_of(&served), Some(8));
        assert!(served.seq > raised.seq);
    }
}
