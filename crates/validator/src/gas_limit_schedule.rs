//! The network's `GAS_LIMIT_SCHEDULE` (EIP-8261), read off every beacon node.
//!
//! The schedule names the default gas limit of a validator with neither its
//! own override nor `--gas-limit` ([`ProposerSettings`]). It identifies no
//! chain, so no node is trusted over another for it, and a node that serves
//! none must not cost the client the schedule another node serves: the first
//! node in `--beacon-nodes` order that serves a non-empty one is taken. An
//! unusable schedule (one that does not decode, or breaks the rules a beacon
//! node holds its own config to) reads as empty, with a warning, in
//! [`crate::beacon_node::dto::config_from_spec_response`].
//!
//! Read at startup, then again every epoch by [`run`], so a node that comes
//! up, or starts serving the key, after the client started is followed
//! without a restart. Without that, a client whose first node served no
//! schedule would sign the built-in 60M into every proposer preference until
//! restarted, pulling the gas limit away from the network's.
//!
//! A schedule once held is kept while the nodes that answer serve none: a node
//! restarted on a build that predates the key, or on a broken config, is far
//! likelier than a network dropping its schedule, and falling back to 60M is
//! exactly what this module exists to avoid. A node serving another non-empty
//! schedule replaces it. Preferences already signed keep the gas limit they
//! were signed with; each one signed after a change carries the new one.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use ethlambda_types::beacon::config::GasLimitSchedule;
use futures_util::future::join_all;
use tracing::{info, warn};

use crate::beacon_node::BeaconNodeApi;
use crate::beacon_node::fallback::FallbackBeaconNode;
use crate::proposer_settings::{DEFAULT_GAS_LIMIT, ProposerSettings, gas_limit_schedule_text};
use crate::slot_clock::SlotClock;

/// One round of asking every node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScheduleRead {
    /// How many nodes answered `/eth/v1/config/spec` at all.
    pub answered: usize,
    /// The first non-empty schedule in `--beacon-nodes` order, with that
    /// node's position, or `None` when no node that answered serves one.
    pub served: Option<(usize, GasLimitSchedule)>,
}

/// Asks every node for its spec at once, so a node that hangs until its
/// request timeout delays the round by that timeout only, and takes the first
/// non-empty schedule in `nodes`' order.
pub(crate) async fn read<B: BeaconNodeApi>(nodes: &[B]) -> ScheduleRead {
    let answers = join_all(nodes.iter().map(|node| node.spec())).await;
    let answered = answers.iter().filter(|answer| answer.is_ok()).count();
    let served = answers.into_iter().enumerate().find_map(|(node, answer)| {
        let schedule = answer.ok()?.gas_limit_schedule;
        (!schedule.is_empty()).then_some((node, schedule))
    });
    ScheduleRead { answered, served }
}

/// What one [`ScheduleFollower::apply`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Applied {
    /// No node answered: nothing changed.
    NoAnswer,
    /// A node served the schedule already held.
    Unchanged,
    /// A node served another schedule, now held and in the settings.
    Took,
    /// Nodes answered but none serves a schedule; whatever was held is kept.
    /// `warned` when this read gave the warning, which is once per run of
    /// such reads, and only while the schedule matters.
    NoneServed { warned: bool },
}

/// The schedule the client holds, and what it has said about it.
pub(crate) struct ScheduleFollower {
    settings: Arc<ProposerSettings>,
    held: GasLimitSchedule,
    /// Whether an empty schedule changes what this client signs: gloas is
    /// scheduled (the schedule applies only from it) and `--gas-limit` was
    /// not given (which would override it). Only then is a missing schedule
    /// worth a warning.
    matters: bool,
    /// Whether the warning for the current run of empty reads was given, so
    /// it is given once per run rather than every epoch.
    warned_empty: bool,
}

impl ScheduleFollower {
    pub(crate) fn new(settings: Arc<ProposerSettings>, matters: bool) -> Self {
        Self {
            settings,
            held: GasLimitSchedule::default(),
            matters,
            warned_empty: false,
        }
    }

    pub(crate) fn held(&self) -> &GasLimitSchedule {
        &self.held
    }

    /// Takes `read` into the proposer settings, logging a change, and warning
    /// once when no node serves a schedule while one matters.
    pub(crate) fn apply(&mut self, read: ScheduleRead) -> Applied {
        let Some((node, schedule)) = read.served else {
            // Nothing to go on when no node answered; when some did, none
            // serves a schedule, and one held is kept (see the module doc).
            if read.answered == 0 {
                return Applied::NoAnswer;
            }
            let warn_now = self.matters && !self.warned_empty;
            if warn_now {
                self.warned_empty = true;
                if self.held.is_empty() {
                    warn!(
                        answered = read.answered,
                        default_gas_limit = DEFAULT_GAS_LIMIT,
                        "No beacon node serves a usable GAS_LIMIT_SCHEDULE while gloas is \
                         scheduled; validators without --gas-limit or their own gas limit \
                         target the default until one does"
                    );
                } else {
                    warn!(
                        answered = read.answered,
                        kept = %gas_limit_schedule_text(&self.held),
                        "No beacon node serves a GAS_LIMIT_SCHEDULE any more; keeping the one \
                         held"
                    );
                }
            }
            return Applied::NoneServed { warned: warn_now };
        };
        self.warned_empty = false;
        if schedule == self.held {
            return Applied::Unchanged;
        }
        info!(
            node,
            previous = %gas_limit_schedule_text(&self.held),
            schedule = %gas_limit_schedule_text(&schedule),
            "Took the gas limit schedule a beacon node serves; validators without --gas-limit \
             or their own gas limit target it"
        );
        self.settings.set_gas_limit_schedule(schedule.clone());
        self.held = schedule;
        Applied::Took
    }
}

/// How far into an epoch's first slot the schedule is read again: half a
/// slot, clear of the boundary's duties.
fn read_time(clock: &SlotClock, epoch_start_slot: u64) -> SystemTime {
    clock.start_of(epoch_start_slot) + clock.slot_duration() / 2
}

/// Reads the schedule off every node once an epoch, for as long as the client
/// runs. Spawned by [`crate::run`] and aborted when it returns.
pub(crate) async fn run<B: BeaconNodeApi>(
    nodes: Arc<FallbackBeaconNode<B>>,
    clock: SlotClock,
    mut follower: ScheduleFollower,
) {
    let slots_per_epoch = ethlambda_types::beacon::preset::slots_per_epoch();
    loop {
        let now = SystemTime::now();
        // The next epoch's read; before genesis, epoch 0's.
        let next_epoch = clock.current_epoch().map_or(0, |epoch| epoch + 1);
        let at = read_time(&clock, next_epoch * slots_per_epoch);
        let wait = at.duration_since(now).unwrap_or_default();
        tokio::time::sleep(wait.max(Duration::from_millis(100))).await;
        follower.apply(read(nodes.nodes()).await);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon_node::mock::MockBeaconNode;
    use ethlambda_types::beacon::config::{Config, GasLimitScheduleEntry};
    use ethlambda_types::beacon::primitives::{BlsPubkey, Bytes32};

    fn schedule(gas_limit: u64) -> GasLimitSchedule {
        vec![GasLimitScheduleEntry {
            epoch: 0,
            gas_limit,
        }]
        .into()
    }

    fn serving(gas_limit: u64) -> MockBeaconNode {
        let mut config = Config::mainnet();
        config.gas_limit_schedule = schedule(gas_limit);
        MockBeaconNode::new().with_spec(config)
    }

    fn down() -> MockBeaconNode {
        let node = MockBeaconNode::new();
        node.failures
            .lock()
            .expect("lock")
            .insert("spec", "down".to_string());
        node
    }

    fn follower() -> (ScheduleFollower, Arc<ProposerSettings>) {
        let settings = Arc::new(ProposerSettings::new(Bytes32::ZERO, None));
        (ScheduleFollower::new(settings.clone(), true), settings)
    }

    const KEY: BlsPubkey = BlsPubkey([1; 48]);

    /// The review's case: the first node serves no schedule (or is down),
    /// a later one does, and the later one's is taken rather than leaving
    /// every preference at 60M.
    #[tokio::test]
    async fn the_first_node_that_serves_a_schedule_is_taken() {
        let nodes = [MockBeaconNode::new(), down(), serving(200_000_000)];
        let read = read(&nodes).await;
        assert_eq!(read.answered, 2);
        assert_eq!(read.served, Some((2, schedule(200_000_000))));

        let (mut follower, settings) = follower();
        assert_eq!(settings.gas_limit(&KEY, 0), DEFAULT_GAS_LIMIT);
        assert_eq!(follower.apply(read), Applied::Took);
        assert_eq!(settings.gas_limit(&KEY, 0), 200_000_000);
    }

    /// Order decides between two nodes that both serve one.
    #[tokio::test]
    async fn the_earlier_node_wins_when_several_serve_one() {
        let nodes = [serving(100_000_000), serving(200_000_000)];
        assert_eq!(read(&nodes).await.served, Some((0, schedule(100_000_000))));
    }

    /// A node that starts serving the schedule after startup is followed at
    /// the next read; one held is kept when the nodes stop serving it, and
    /// replaced by another non-empty one.
    #[tokio::test]
    async fn a_schedule_is_followed_kept_and_replaced() {
        let node = MockBeaconNode::new();
        let nodes = std::slice::from_ref(&node);
        let (mut follower, settings) = follower();

        let none = Applied::NoneServed { warned: true };
        assert_eq!(follower.apply(read(nodes).await), none, "none served yet");
        assert_eq!(settings.gas_limit(&KEY, 0), DEFAULT_GAS_LIMIT);

        let mut config = Config::mainnet();
        config.gas_limit_schedule = schedule(200_000_000);
        node.set_spec(config.clone());
        assert_eq!(follower.apply(read(nodes).await), Applied::Took);
        assert_eq!(settings.gas_limit(&KEY, 0), 200_000_000);
        assert_eq!(follower.apply(read(nodes).await), Applied::Unchanged);

        node.set_spec(Config::mainnet());
        assert_eq!(follower.apply(read(nodes).await), none, "kept, and said so");
        assert_eq!(follower.held(), &schedule(200_000_000));
        assert_eq!(settings.gas_limit(&KEY, 0), 200_000_000);

        config.gas_limit_schedule = schedule(300_000_000);
        node.set_spec(config);
        assert_eq!(follower.apply(read(nodes).await), Applied::Took, "replaced");
        assert_eq!(settings.gas_limit(&KEY, 0), 300_000_000);
    }

    /// The review's other half: a missing schedule is warned about, once per
    /// run of empty reads rather than every epoch, and only when it changes
    /// what the client signs (gloas scheduled, no `--gas-limit`).
    #[tokio::test]
    async fn a_missing_schedule_is_warned_about_once_per_run_when_it_matters() {
        let empty = [MockBeaconNode::new()];
        let (mut follower, _) = follower();
        let warned = Applied::NoneServed { warned: true };
        let quiet = Applied::NoneServed { warned: false };
        assert_eq!(follower.apply(read(&empty).await), warned);
        assert_eq!(follower.apply(read(&empty).await), quiet, "once per run");
        follower.apply(read(&[serving(200_000_000)]).await);
        assert_eq!(follower.apply(read(&empty).await), warned, "a new run");

        let settings = Arc::new(ProposerSettings::new(Bytes32::ZERO, None));
        let mut irrelevant = ScheduleFollower::new(settings, false);
        assert_eq!(irrelevant.apply(read(&empty).await), quiet);
    }

    /// No node answering changes nothing.
    #[tokio::test]
    async fn no_answer_changes_nothing() {
        let (mut follower, settings) = follower();
        follower.apply(read(&[serving(200_000_000)]).await);
        assert_eq!(
            follower.apply(read(&[down(), down()]).await),
            Applied::NoAnswer
        );
        assert_eq!(settings.gas_limit(&KEY, 0), 200_000_000);
    }
}
