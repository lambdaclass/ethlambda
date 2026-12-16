//! The official `light_client/data_collection` vectors, run through the
//! collector the node runs.
//!
//! Each case replays blocks and head changes, reorgs across forks and sync
//! committee periods among them, and lists after every head what a full node
//! serves: the bootstraps of finalized checkpoint blocks, each period's best
//! update, and the latest finality and optimistic updates. The state
//! transition's own suite checks how one update is derived; this one checks
//! what the node keeps of them.
//!
//! The release ships these for the minimal preset only, so a mainnet run has
//! none. A case is only known once the fixture tree is walked, hence the
//! harness (see `beacon_spec_tests.rs` in the state transition).

use std::{
    collections::{BTreeSet, HashMap},
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use ethlambda_blockchain::light_client::LightClientCollector;
use ethlambda_state_transition::beacon::stf::{self, ExecutionEngine, OwnedBlockCaches};
use ethlambda_storage::{ForkCheckpoints, Store, backend::InMemoryBackend};
use ethlambda_types::{
    beacon::{
        config::Config,
        containers::{
            BeaconState, SignedBeaconBlock, altair, bellatrix, capella, deneb, electra, gloas, heze,
        },
        fork::ForkName,
        fork_digest::compute_fork_digest,
        preset::Preset,
        signing::compute_epoch_at_slot,
    },
    primitives::H256,
};
use libtest_mimic::{Arguments, Failed, Trial};
use serde::Deserialize;

type Result<T> = std::result::Result<T, Failed>;

fn main() {
    if let Ok(preset) = std::env::var("BEACON_SPEC_PRESET") {
        let preset: Preset = preset
            .parse()
            .expect("BEACON_SPEC_PRESET is mainnet or minimal");
        Preset::select(preset).expect("nothing has read a preset yet");
    }
    let trials = if Preset::active() == Preset::Minimal {
        let trials = trials();
        assert!(!trials.is_empty(), "the suite matched no case");
        trials
    } else {
        Vec::new()
    };
    libtest_mimic::run(&Arguments::from_args(), trials).exit();
}

fn trials() -> Vec<Trial> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../consensus-spec-tests/tests")
        .join(Preset::active().name());
    let mut trials = Vec::new();
    for fork in ForkName::ALL {
        let suite = root
            .join(fork.as_str())
            .join("light_client/data_collection/pyspec_tests");
        for case in fs::read_dir(suite).into_iter().flatten() {
            let directory = case.expect("the case directory reads").path();
            let case = directory.file_name().expect("a name").to_string_lossy();
            let name = format!("data_collection/{}/{case}", fork.as_str());
            trials.push(Trial::test(name, move || Case { directory, fork }.run()));
        }
    }
    trials
}

struct Case {
    directory: PathBuf,
    fork: ForkName,
}

/// One item of `steps.yaml`: exactly one of these is set.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    new_block: Option<ForkedFile>,
    new_head: Option<NewHead>,
}

/// An object in a file of its own, and the digest it would travel under.
#[derive(Deserialize)]
struct ForkedFile {
    fork_digest: String,
    data: String,
}

#[derive(Deserialize)]
struct NewHead {
    head_block_root: H256,
    checks: Checks,
}

#[derive(Deserialize)]
struct Checks {
    bootstraps: Vec<ExpectedBootstrap>,
    best_updates: Vec<ExpectedUpdate>,
    latest_finality_update: Option<ForkedFile>,
    latest_optimistic_update: Option<ForkedFile>,
}

#[derive(Deserialize)]
struct ExpectedBootstrap {
    block_root: H256,
    bootstrap: Option<ForkedFile>,
}

#[derive(Deserialize)]
struct ExpectedUpdate {
    period: u64,
    update: Option<ForkedFile>,
}

impl Case {
    fn yaml<T: serde::de::DeserializeOwned>(&self, name: &str) -> T {
        let path = self.directory.join(format!("{name}.yaml"));
        let text = fs::read_to_string(&path).expect("the file reads");
        serde_yaml_ng::from_str(&text).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
    }

    fn ssz(&self, name: &str) -> Vec<u8> {
        let path = self.directory.join(format!("{name}.ssz_snappy"));
        let compressed = fs::read(&path).expect("the file reads");
        snap::raw::Decoder::new()
            .decompress_vec(&compressed)
            .expect("raw snappy")
    }

    fn run(self) -> std::result::Result<(), Failed> {
        let mut config: Config = self.yaml("config");
        config.seconds_per_slot = config.slot_duration_ms / 1000;
        let state = BeaconState::from_ssz(self.fork, &self.ssz("initial_state"))
            .map_err(|err| format!("the initial state does not decode: {err:?}"))?;
        let mut node = Node::new(state, config);
        for (index, step) in self.yaml::<Vec<Step>>("steps").into_iter().enumerate() {
            let outcome = match (step.new_block, step.new_head) {
                (Some(file), None) => node.import(&self, &file),
                (None, Some(head)) => {
                    node.set_head(head.head_block_root);
                    node.check(&self, &head.checks)
                }
                _ => Err("not exactly one kind of step".into()),
            };
            outcome.map_err(|err| {
                let message = err.message().unwrap_or("no message");
                Failed::from(format!("step {index}: {message}"))
            })?;
        }
        Ok(())
    }
}

/// As much of a node as the collector sees.
struct Node {
    config: Config,
    caches: OwnedBlockCaches,
    genesis_validators_root: H256,
    store: Store,
    collector: LightClientCollector,
    states: HashMap<H256, BeaconState>,
    finalized_slot: u64,
    /// Every block a step so far has listed a bootstrap for.
    listed_bootstraps: BTreeSet<H256>,
}

impl Node {
    fn new(state: BeaconState, config: Config) -> Self {
        let genesis = genesis_block(&state);
        let root = genesis.message_hash_tree_root();
        let checkpoint = Store::beacon_checkpoint_as_stored(state.finalized_checkpoint());
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::new()),
            state.genesis_time(),
            config.clone(),
            root,
            ethlambda_types::checkpoint::Checkpoint { root, ..checkpoint },
            0,
        );
        store.insert_signed_block(root, genesis).unwrap();
        store.index_beacon_anchor(root).unwrap();
        store.insert_state(root, state.clone()).unwrap();
        store
            .update_checkpoints(ForkCheckpoints::head_only(root))
            .unwrap();
        let mut collector = LightClientCollector::resume(&store);
        collector.collect(&store);
        Self {
            config,
            caches: OwnedBlockCaches::default(),
            genesis_validators_root: state.genesis_validators_root(),
            store,
            collector,
            states: HashMap::from([(root, state)]),
            finalized_slot: 0,
            listed_bootstraps: BTreeSet::new(),
        }
    }

    fn digest(&self, slot: u64) -> String {
        let epoch = compute_epoch_at_slot(slot);
        let digest = compute_fork_digest(&self.config, self.genesis_validators_root, epoch);
        format!("0x{}", hex::encode(digest))
    }

    fn import(&mut self, case: &Case, file: &ForkedFile) -> Result<()> {
        let ssz = case.ssz(&file.data);
        // The slot leads a signed block's message, past the offset and the
        // signature, in every fork.
        let slot = u64::from_le_bytes(ssz[100..108].try_into().expect("eight bytes"));
        if self.digest(slot) != file.fork_digest {
            return Err("the block travels under another fork's digest".into());
        }
        let fork = self.config.fork_at_epoch(compute_epoch_at_slot(slot));
        let block = SignedBeaconBlock::from_ssz(fork, &ssz)
            .map_err(|err| format!("the block does not decode: {err:?}"))?;
        let mut state = self.states[&block.parent_root()].clone();
        stf::state_transition(
            &mut state,
            &block,
            true,
            &self.config,
            &ExecutionEngine::valid(),
            self.caches.caches(),
        )
        .map_err(|err| format!("block at {} rejected: {err:?}", block.slot()))?;
        // As an import leaves it.
        state.latest_block_header_mut().state_root = block.state_root();
        let root = block.message_hash_tree_root();
        self.store.insert_signed_block(root, block).unwrap();
        self.store.insert_state(root, state.clone()).unwrap();
        self.states.insert(root, state);
        Ok(())
    }

    /// Moves the head, finality with it, as fork choice and the chain actor do.
    fn set_head(&mut self, head: H256) {
        let checkpoint = self.states[&head].finalized_checkpoint();
        let finalized = Store::beacon_checkpoint_as_stored(checkpoint);
        let finalized = (finalized.slot > self.finalized_slot).then(|| {
            self.finalized_slot = finalized.slot;
            finalized
        });
        self.store
            .update_checkpoints(ForkCheckpoints::new(head, None, finalized))
            .unwrap();
        self.store.prune_finalized_states().unwrap();
        self.collector.collect(&self.store);
        // A restart at any point changes nothing.
        self.collector = LightClientCollector::resume(&self.store);
        self.collector.collect(&self.store);
    }

    /// Checks one object against its file, and against the digest it would
    /// travel under, which is that of its own slot.
    fn expect(
        &self,
        case: &Case,
        what: &str,
        actual: Option<(u64, Vec<u8>)>,
        file: Option<&ForkedFile>,
    ) -> Result<()> {
        match (actual, file) {
            (None, None) => Ok(()),
            (Some((slot, ssz)), Some(file)) => {
                if self.digest(slot) != file.fork_digest {
                    return Err(format!("{what} is of another fork").into());
                }
                if ssz != case.ssz(&file.data) {
                    return Err(format!("{what} is not {}", file.data).into());
                }
                Ok(())
            }
            (actual, _) => Err(format!(
                "{what} is {}, and the fixture says otherwise",
                if actual.is_some() { "kept" } else { "not kept" }
            )
            .into()),
        }
    }

    fn check(&mut self, case: &Case, checks: &Checks) -> Result<()> {
        for expected in &checks.bootstraps {
            let root = expected.block_root;
            let kept = self.store.light_client_bootstrap(&root).unwrap();
            self.expect(
                case,
                &format!("the bootstrap of {root:?}"),
                kept.map(|kept| (kept.slot, kept.ssz)),
                expected.bootstrap.as_ref(),
            )?;
        }
        // Against every step so far, not this one alone: the reference
        // collector advances a finalized block's stored state in place when the
        // block is the last before a period whose first slot is empty, and from
        // then on lists that block under a root no block has.
        let listed = checks
            .bootstraps
            .iter()
            .filter(|expected| expected.bootstrap.is_some());
        self.listed_bootstraps
            .extend(listed.map(|expected| expected.block_root));
        // What finality has judged and kept is what the reference lists.
        let waiting: BTreeSet<H256> = self
            .store
            .unfinalized_light_client_bootstraps(u64::MAX)
            .unwrap()
            .into_iter()
            .map(|(_, root)| root)
            .collect();
        for root in self.states.keys() {
            let kept = self.store.light_client_bootstrap(root).unwrap().is_some();
            if kept && !waiting.contains(root) && !self.listed_bootstraps.contains(root) {
                return Err(format!("no step has listed a bootstrap for {root:?}").into());
            }
        }

        let mut periods = 0;
        for expected in &checks.best_updates {
            let kept = self
                .store
                .light_client_best_update(expected.period)
                .unwrap();
            periods += usize::from(kept.is_some());
            self.expect(
                case,
                &format!("the best update of period {}", expected.period),
                kept.map(|kept| (kept.provenance.attested_slot, kept.ssz)),
                expected.update.as_ref(),
            )?;
        }
        let mut held = 0;
        for period in 0..64 {
            held += usize::from(
                self.store
                    .light_client_best_update(period)
                    .unwrap()
                    .is_some(),
            );
        }
        if held != periods {
            return Err(format!("{held} periods have a best update, not {periods}").into());
        }

        let latest = self.store.latest_light_client().load();
        let attested_slot = |root: &H256| self.states[root].slot();
        let latest_of = |update: &Option<Arc<ethlambda_storage::light_client::EncodedUpdate>>| {
            update
                .as_ref()
                .map(|update| (attested_slot(&update.attested_root), update.ssz.to_vec()))
        };
        self.expect(
            case,
            "the latest finality update",
            latest_of(&latest.finality),
            checks.latest_finality_update.as_ref(),
        )?;
        self.expect(
            case,
            "the latest optimistic update",
            latest_of(&latest.optimistic),
            checks.latest_optimistic_update.as_ref(),
        )
    }
}

/// The block a genesis state's `latest_block_header` summarizes, which no case
/// ships: an empty body, with the state's own bid in gloas's and heze's.
fn genesis_block(state: &BeaconState) -> SignedBeaconBlock {
    macro_rules! genesis {
        ($variant:ident, $module:ident, $body:expr) => {
            SignedBeaconBlock::$variant($module::SignedBeaconBlock {
                message: $module::BeaconBlock {
                    slot: 0,
                    proposer_index: 0,
                    parent_root: H256::ZERO,
                    state_root: state.hash_tree_root(),
                    body: $body,
                },
                signature: Default::default(),
            })
        };
    }
    match state {
        BeaconState::Altair(_) => {
            genesis!(Altair, altair, altair::BeaconBlockBody::default())
        }
        BeaconState::Bellatrix(_) => {
            genesis!(Bellatrix, bellatrix, bellatrix::BeaconBlockBody::empty())
        }
        BeaconState::Capella(_) => {
            genesis!(Capella, capella, capella::BeaconBlockBody::empty())
        }
        BeaconState::Deneb(_) => genesis!(Deneb, deneb, deneb::BeaconBlockBody::empty()),
        BeaconState::Electra(_) => {
            genesis!(Electra, electra, electra::BeaconBlockBody::empty())
        }
        BeaconState::Fulu(_) => genesis!(Fulu, electra, electra::BeaconBlockBody::empty()),
        BeaconState::Gloas(gloas_state) => {
            let mut body = gloas::BeaconBlockBody::empty();
            body.signed_execution_payload_bid.message =
                gloas_state.latest_execution_payload_bid.clone();
            genesis!(Gloas, gloas, body)
        }
        BeaconState::Heze(heze_state) => {
            let mut body = heze::BeaconBlockBody::empty();
            body.signed_execution_payload_bid.message =
                heze_state.latest_execution_payload_bid.clone();
            genesis!(Heze, heze, body)
        }
        BeaconState::Phase0(_) | BeaconState::Pq(_) | BeaconState::Lean(_) => {
            panic!("no light client data starts here")
        }
    }
}
