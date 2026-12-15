//! Maps `tracing` targets (Rust module paths) to the subsystem badge shown in logs.
//!
//! Targets are never renamed: operators and tools filter on exact module paths
//! such as `ethlambda_p2p::gossipsub` (`RUST_LOG` directives name them too). The
//! badge is derived from the target instead, or taken from an explicit
//! `component = "..."` event field, which always wins.

/// Part of the node an event comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Subsystem {
    /// Process plumbing: startup, shutdown, configuration, anything unmapped.
    Node,
    /// The Ethereum Beacon Chain: its state transition and chain actor half.
    Beacon,
    /// Lean consensus: its state transition, store and block building.
    Lean,
    /// Fork choice, fork-digest rollover and fork activation.
    Fork,
    /// Range and by-root sync, checkpoint sync, req/resp serving.
    Sync,
    /// Peers, discovery, the swarm.
    P2p,
    /// Gossip validation and relay.
    Gossip,
    /// Data availability: data columns, blobs, KZG, reconstruction, custody.
    Da,
    /// The Engine API and the execution client behind it.
    Engine,
    /// The HTTP API servers.
    Rpc,
    /// Validator client duties.
    Val,
    /// Signing, keys and slashing protection.
    Sign,
    /// The database.
    Store,
    /// Timing, metrics, telemetry, benchmarks.
    Perf,
    /// The embedded ethrex execution client (`include-ethrex`).
    Ethrex,
    /// The logging system itself (coalescing summaries, sink failures).
    Logs,
}

/// Width of the badge column in the pretty layout. Every badge fits.
pub const BADGE_WIDTH: usize = 6;

/// The chain-generic targets: modules that log for whichever chain the process
/// runs, so their badge is the process's chain badge ([`Subsystem::resolve`]).
const CHAIN_GENERIC: &[&str] = &["ethlambda_blockchain"];

/// Matching rules, most specific first. A rule with `boundary` only matches the
/// module itself or its children (`ethlambda_p2p::req_resp` and
/// `ethlambda_p2p::req_resp::x`, never `ethlambda_p2p::req_respx`). A rule
/// without it is a plain prefix, used for module and crate families such as the
/// `ethlambda_blockchain::beacon_*` modules or every `libp2p_*` crate.
const RULES: &[(&str, bool, Subsystem)] = &[
    ("ethlambda_logging", true, Subsystem::Logs),
    // The binary's own modules.
    ("ethlambda::benchmark", true, Subsystem::Perf),
    ("ethlambda::era", true, Subsystem::Perf),
    ("ethlambda::checkpoint_sync", true, Subsystem::Sync),
    ("ethlambda::validator", true, Subsystem::Val),
    ("ethlambda::voluntary_exit", true, Subsystem::Val),
    ("ethlambda::slashing_protection", true, Subsystem::Sign),
    ("ethlambda::keygen", true, Subsystem::Sign),
    ("ethlambda", true, Subsystem::Node),
    // Networking.
    ("ethlambda_p2p::gossipsub", true, Subsystem::Gossip),
    ("ethlambda_p2p::req_resp", true, Subsystem::Sync),
    ("ethlambda_p2p::peer_heads", true, Subsystem::Sync),
    ("ethlambda_p2p::beacon::column_checks", true, Subsystem::Da),
    (
        "ethlambda_p2p::beacon::deferred_columns",
        true,
        Subsystem::Da,
    ),
    ("ethlambda_p2p::beacon::engine_columns", true, Subsystem::Da),
    (
        "ethlambda_p2p::beacon::validator_custody",
        true,
        Subsystem::Da,
    ),
    ("ethlambda_p2p::beacon::handler", true, Subsystem::Sync),
    ("ethlambda_p2p::beacon::protocols", true, Subsystem::Sync),
    ("ethlambda_p2p::beacon::transition", true, Subsystem::Fork),
    (
        "ethlambda_p2p::beacon::fork_schedule",
        true,
        Subsystem::Fork,
    ),
    ("ethlambda_p2p::beacon::verdict", true, Subsystem::Gossip),
    (
        "ethlambda_p2p::beacon::parked_votes",
        true,
        Subsystem::Gossip,
    ),
    ("ethlambda_p2p::beacon::scoring", true, Subsystem::Gossip),
    ("ethlambda_p2p::beacon::topics", true, Subsystem::Gossip),
    (
        "ethlambda_p2p::beacon::sync_committee",
        true,
        Subsystem::Gossip,
    ),
    (
        "ethlambda_p2p::beacon::builder_market",
        true,
        Subsystem::Gossip,
    ),
    (
        "ethlambda_p2p::beacon::envelope_checks",
        true,
        Subsystem::Gossip,
    ),
    ("ethlambda_p2p", true, Subsystem::P2p),
    // The chain actor, by module; its root is chain-generic.
    ("ethlambda_blockchain::beacon_blobs", true, Subsystem::Da),
    ("ethlambda_blockchain::beacon_columns", true, Subsystem::Da),
    (
        "ethlambda_blockchain::beacon_reconstruction",
        true,
        Subsystem::Da,
    ),
    (
        "ethlambda_blockchain::beacon_engine",
        true,
        Subsystem::Engine,
    ),
    (
        "ethlambda_blockchain::payload_attributes",
        true,
        Subsystem::Engine,
    ),
    ("ethlambda_blockchain::glamsterdam", true, Subsystem::Fork),
    ("ethlambda_blockchain::fork_choice", true, Subsystem::Fork),
    (
        "ethlambda_blockchain::fork_choice_tree",
        true,
        Subsystem::Fork,
    ),
    ("ethlambda_blockchain::sync_status", true, Subsystem::Sync),
    ("ethlambda_blockchain::key_manager", true, Subsystem::Sign),
    ("ethlambda_blockchain::metrics", true, Subsystem::Perf),
    ("ethlambda_blockchain::beacon", false, Subsystem::Beacon),
    ("ethlambda_blockchain::store", true, Subsystem::Lean),
    ("ethlambda_blockchain::block_builder", true, Subsystem::Lean),
    ("ethlambda_blockchain::aggregation", true, Subsystem::Lean),
    ("ethlambda_blockchain::reaggregate", true, Subsystem::Lean),
    ("ethlambda_blockchain::coverage", true, Subsystem::Lean),
    ("ethlambda_fork_choice", true, Subsystem::Fork),
    // State transition: beacon by module, lean at the root.
    (
        "ethlambda_state_transition::beacon::fork_choice",
        true,
        Subsystem::Fork,
    ),
    (
        "ethlambda_state_transition::beacon::fast_confirmation",
        true,
        Subsystem::Fork,
    ),
    (
        "ethlambda_state_transition::beacon::gossip",
        true,
        Subsystem::Gossip,
    ),
    (
        "ethlambda_state_transition::beacon::kzg",
        true,
        Subsystem::Da,
    ),
    (
        "ethlambda_state_transition::beacon::das",
        true,
        Subsystem::Da,
    ),
    (
        "ethlambda_state_transition::beacon::data_columns",
        true,
        Subsystem::Da,
    ),
    (
        "ethlambda_state_transition::beacon::blob_recovery",
        true,
        Subsystem::Da,
    ),
    (
        "ethlambda_state_transition::beacon::column_reconstruction",
        true,
        Subsystem::Da,
    ),
    (
        "ethlambda_state_transition::beacon",
        true,
        Subsystem::Beacon,
    ),
    ("ethlambda_state_transition", true, Subsystem::Lean),
    // Execution.
    ("ethlambda_engine", true, Subsystem::Engine),
    ("ethlambda_ethrex", true, Subsystem::Ethrex),
    // ethrex's discv5 server is this node's own peer discovery, in every build.
    ("ethrex_p2p::discovery", true, Subsystem::P2p),
    ("ethrex", false, Subsystem::Ethrex),
    // Validator client.
    ("ethlambda_validator::signing", true, Subsystem::Sign),
    ("ethlambda_validator::keys", true, Subsystem::Sign),
    (
        "ethlambda_validator::slashing_protection",
        true,
        Subsystem::Sign,
    ),
    ("ethlambda_validator", true, Subsystem::Val),
    ("ethlambda_crypto", true, Subsystem::Sign),
    // Everything else of ours.
    ("ethlambda_storage", true, Subsystem::Store),
    ("ethlambda_rpc", true, Subsystem::Rpc),
    ("ethlambda_telemetry", true, Subsystem::Perf),
    ("ethlambda_metrics", true, Subsystem::Perf),
    // Third-party networking crates.
    ("libp2p_gossipsub", true, Subsystem::Gossip),
    ("libp2p", false, Subsystem::P2p),
    ("discv5", true, Subsystem::P2p),
    ("quinn", false, Subsystem::P2p),
    ("yamux", true, Subsystem::P2p),
    ("multistream_select", true, Subsystem::P2p),
];

impl Subsystem {
    /// Derives the subsystem from an event's target, `Node` when no rule
    /// matches. Chain-generic targets resolve to `Node` here; see
    /// [`Subsystem::resolve`].
    pub fn from_target(target: &str) -> Subsystem {
        Self::resolve(target, Subsystem::Node)
    }

    /// Derives the subsystem from an event's target, with `chain` (the process's
    /// chain badge, `Beacon` or `Lean`) for the modules that log for whichever
    /// chain the process follows.
    pub fn resolve(target: &str, chain: Subsystem) -> Subsystem {
        for (prefix, boundary, subsystem) in RULES {
            if module_matches(target, prefix, *boundary) {
                return *subsystem;
            }
        }
        if CHAIN_GENERIC
            .iter()
            .any(|prefix| module_matches(target, prefix, true))
        {
            return chain;
        }
        Subsystem::Node
    }

    /// Parses a `component` field value (case-insensitive badge name).
    pub fn from_name(name: &str) -> Option<Subsystem> {
        Subsystem::ALL
            .iter()
            .copied()
            .find(|subsystem| subsystem.name().eq_ignore_ascii_case(name.trim()))
    }

    /// Badge text, at most [`BADGE_WIDTH`] characters.
    pub fn name(self) -> &'static str {
        match self {
            Subsystem::Node => "node",
            Subsystem::Beacon => "beacon",
            Subsystem::Lean => "lean",
            Subsystem::Fork => "fork",
            Subsystem::Sync => "sync",
            Subsystem::P2p => "p2p",
            Subsystem::Gossip => "gossip",
            Subsystem::Da => "da",
            Subsystem::Engine => "engine",
            Subsystem::Rpc => "rpc",
            Subsystem::Val => "val",
            Subsystem::Sign => "sign",
            Subsystem::Store => "store",
            Subsystem::Perf => "perf",
            Subsystem::Ethrex => "ethrex",
            Subsystem::Logs => "logs",
        }
    }

    pub const ALL: [Subsystem; 16] = [
        Subsystem::Node,
        Subsystem::Beacon,
        Subsystem::Lean,
        Subsystem::Fork,
        Subsystem::Sync,
        Subsystem::P2p,
        Subsystem::Gossip,
        Subsystem::Da,
        Subsystem::Engine,
        Subsystem::Rpc,
        Subsystem::Val,
        Subsystem::Sign,
        Subsystem::Store,
        Subsystem::Perf,
        Subsystem::Ethrex,
        Subsystem::Logs,
    ];
}

fn module_matches(target: &str, prefix: &str, boundary: bool) -> bool {
    target
        .strip_prefix(prefix)
        .is_some_and(|rest| !boundary || rest.is_empty() || rest.starts_with("::"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_map_to_subsystems() {
        let cases = [
            ("ethlambda", Subsystem::Node),
            ("ethlambda::checkpoint_sync", Subsystem::Sync),
            ("ethlambda::benchmark::synthetic", Subsystem::Perf),
            ("ethlambda::validator", Subsystem::Val),
            ("ethlambda::keygen", Subsystem::Sign),
            ("ethlambda_p2p::gossipsub", Subsystem::Gossip),
            ("ethlambda_p2p::gossipsub::handler", Subsystem::Gossip),
            ("ethlambda_p2p::req_resp", Subsystem::Sync),
            ("ethlambda_p2p::req_resp::handlers", Subsystem::Sync),
            ("ethlambda_p2p::beacon::column_checks", Subsystem::Da),
            ("ethlambda_p2p::beacon::verdict", Subsystem::Gossip),
            ("ethlambda_p2p::beacon::transition", Subsystem::Fork),
            ("ethlambda_p2p::beacon::handler", Subsystem::Sync),
            ("ethlambda_p2p::beacon::swarm", Subsystem::P2p),
            ("ethlambda_p2p::discovery", Subsystem::P2p),
            ("ethlambda_p2p", Subsystem::P2p),
            ("ethlambda_blockchain::fork_choice", Subsystem::Fork),
            ("ethlambda_blockchain::fork_choice_tree", Subsystem::Fork),
            ("ethlambda_blockchain::glamsterdam", Subsystem::Fork),
            ("ethlambda_blockchain::beacon_columns", Subsystem::Da),
            ("ethlambda_blockchain::beacon_engine", Subsystem::Engine),
            ("ethlambda_blockchain::beacon_envelope", Subsystem::Beacon),
            ("ethlambda_blockchain::store", Subsystem::Lean),
            ("ethlambda_blockchain::key_manager", Subsystem::Sign),
            ("ethlambda_fork_choice", Subsystem::Fork),
            (
                "ethlambda_state_transition::beacon::fork_choice",
                Subsystem::Fork,
            ),
            (
                "ethlambda_state_transition::beacon::stf::gloas",
                Subsystem::Beacon,
            ),
            ("ethlambda_state_transition::beacon::kzg", Subsystem::Da),
            ("ethlambda_state_transition", Subsystem::Lean),
            ("ethlambda_engine", Subsystem::Engine),
            ("ethlambda_engine::client", Subsystem::Engine),
            ("ethlambda_ethrex", Subsystem::Ethrex),
            ("ethrex_p2p::discovery::server", Subsystem::P2p),
            ("ethrex_p2p::rlpx", Subsystem::Ethrex),
            ("ethrex_blockchain", Subsystem::Ethrex),
            ("ethrex", Subsystem::Ethrex),
            ("ethlambda_validator", Subsystem::Val),
            ("ethlambda_validator::duties", Subsystem::Val),
            ("ethlambda_validator::signing", Subsystem::Sign),
            ("ethlambda_validator::keys::web3signer", Subsystem::Sign),
            ("ethlambda_storage", Subsystem::Store),
            ("ethlambda_storage::beacon_api_index", Subsystem::Store),
            ("ethlambda_rpc::beacon", Subsystem::Rpc),
            ("ethlambda_telemetry", Subsystem::Perf),
            ("ethlambda_logging::dedup", Subsystem::Logs),
            ("libp2p_gossipsub::behaviour", Subsystem::Gossip),
            ("libp2p_swarm", Subsystem::P2p),
            ("hyper::proto", Subsystem::Node),
            ("", Subsystem::Node),
        ];
        for (target, expected) in cases {
            assert_eq!(Subsystem::from_target(target), expected, "target {target}");
        }
    }

    #[test]
    fn module_boundaries_are_respected() {
        // `ethlambda_p2p::req_respx` is not the req_resp module.
        assert_eq!(
            Subsystem::from_target("ethlambda_p2p::req_respx"),
            Subsystem::P2p
        );
        // The binary's `ethlambda` root never swallows `ethlambda_*` crates.
        assert_eq!(Subsystem::from_target("ethlambdax"), Subsystem::Node);
        assert_eq!(
            Subsystem::from_target("ethlambda_rpc"),
            Subsystem::Rpc,
            "`ethlambda` is a boundary rule"
        );
    }

    #[test]
    fn chain_generic_targets_take_the_process_chain() {
        assert_eq!(
            Subsystem::resolve("ethlambda_blockchain", Subsystem::Beacon),
            Subsystem::Beacon
        );
        assert_eq!(
            Subsystem::resolve("ethlambda_blockchain::import_timing", Subsystem::Lean),
            Subsystem::Lean
        );
        // A specific rule still wins over the chain default.
        assert_eq!(
            Subsystem::resolve("ethlambda_blockchain::store", Subsystem::Beacon),
            Subsystem::Lean
        );
        assert_eq!(
            Subsystem::from_target("ethlambda_blockchain"),
            Subsystem::Node
        );
    }

    #[test]
    fn badge_names_round_trip_and_fit_the_column() {
        assert_eq!(Subsystem::ALL.len(), 16);
        for subsystem in Subsystem::ALL {
            assert!(subsystem.name().len() <= BADGE_WIDTH, "{subsystem:?}");
            assert_eq!(Subsystem::from_name(subsystem.name()), Some(subsystem));
        }
        assert_eq!(Subsystem::from_name(" ENGINE "), Some(Subsystem::Engine));
        assert_eq!(Subsystem::from_name("unknown"), None);
    }
}
