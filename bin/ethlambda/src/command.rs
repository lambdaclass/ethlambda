//! Sub-command definition and dispatch.
//!
//! `node`, `beacon`, `benchmark`, `validator`, `keygen`, `explain` and `logs`
//! are ordinary clap sub-commands, so clap owns their help, usage lines and error messages. The
//! one thing clap cannot express is a *default* sub-command, and the node
//! needs one: the Dockerfile, lean-quickstart, the hive shim and the devnet
//! skills all invoke the binary as a bare list of node flags, from before
//! there was anything else to run. That form keeps working because a missing
//! sub-command is filled in as `node` before parsing — see
//! [`default_subcommand`].

use std::{ffi::OsString, path::PathBuf};

use clap::Parser;

use ethlambda_logging::{
    diff::DiffFormat,
    digest::{
        DEFAULT_BUDGET_TOKENS, DigestFocus, DigestFormat, MAX_BUDGET_TOKENS, MIN_BUDGET_TOKENS,
    },
    log_parser::SinceFilter,
};

use crate::benchmark::BenchmarkOptions;
use crate::cli::{BeaconOptions, NodeOptions};
use crate::era::ReplayEraOptions;
use crate::keygen::KeygenOptions;
use crate::version;

/// Tokens that already say what to run, so no default is inserted ahead of
/// them. `help` is clap's own generated sub-command (`ethlambda help node`).
///
/// Every sub-command must be listed. A missing one would have `node` inserted
/// ahead of it, making it unreachable from the command line.
const EXPLICIT: &[&str] = &[
    NODE,
    BEACON,
    BENCHMARK,
    REPLAY_ERA,
    VALIDATOR,
    VOLUNTARY_EXIT,
    SLASHING_PROTECTION,
    KEYGEN,
    EXPLAIN,
    LOGS,
    "help",
    "-h",
    "--help",
    "-V",
    "--version",
];

const NODE: &str = "node";
const BEACON: &str = "beacon";
const BENCHMARK: &str = "benchmark";
const REPLAY_ERA: &str = "replay-era";
const VALIDATOR: &str = "validator";
const VOLUNTARY_EXIT: &str = "voluntary-exit";
const SLASHING_PROTECTION: &str = "slashing-protection";
const KEYGEN: &str = "keygen";
const EXPLAIN: &str = "explain";
const LOGS: &str = "logs";

#[derive(Debug, clap::Parser)]
#[command(
    name = "ethlambda",
    author = "LambdaClass",
    version = version::client_version(),
    about = "ethlambda consensus client",
    // `--version` used to sit on the node options, so it was accepted after
    // node flags; `ethereum/hive` builds its image that way. Propagating it to
    // the sub-commands keeps those invocations working.
    propagate_version = true
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// What the command line asked the binary to do.
#[derive(Debug, clap::Subcommand)]
pub(crate) enum Command {
    /// Run the consensus node (default when no sub-command is given).
    ///
    /// `ethlambda --genesis ...` and `ethlambda node --genesis ...` are the
    /// same invocation.
    //
    // Deliberately not part of the doc comment above, which clap renders as
    // this sub-command's `long_about`: `display_name` keeps `--version`
    // printing `ethlambda <version>` after node flags, as it did when the node
    // flags were the whole command line. It is still listed and invoked as
    // `node`.
    #[command(display_name = "ethlambda")]
    Node(NodeOptions),
    /// Follow the Ethereum Beacon Chain.
    Beacon(BeaconOptions),
    /// Benchmark block building offline against a controlled workload.
    Benchmark(BenchmarkOptions),
    /// Replay real chain history from `.era` files and check it against the stored states.
    ReplayEra(ReplayEraOptions),
    /// Run the beacon-chain validator client against a beacon node's HTTP API.
    Validator(crate::validator::ValidatorOptions),
    /// Sign a voluntary exit for one validator and publish it to a beacon node.
    ///
    /// Irreversible once the chain processes it. Asks for a confirmation phrase
    /// before publishing unless --no-confirmation is given.
    VoluntaryExit(crate::voluntary_exit::VoluntaryExitOptions),
    /// Import or export the validator client's EIP-3076 slashing-protection
    /// history, offline.
    SlashingProtection(crate::slashing_protection::SlashingProtectionOptions),
    /// Generate validator XMSS keys for a genesis.
    Keygen(KeygenOptions),
    /// Explain a diagnostic code (`W-EL-001`, `E-STORE-001`, ...) logged in a
    /// `code` field: what it means, why it happens and what to do. Offline.
    Explain(ExplainOptions),
    /// Read what a running or stopped process left in its `--log.dir`.
    Logs {
        #[command(subcommand)]
        command: LogsCommand,
    },
}

/// `ethlambda explain`'s arguments.
#[derive(Debug, clap::Args)]
pub(crate) struct ExplainOptions {
    /// The code to explain, in any case.
    #[arg(required_unless_present = "list", conflicts_with = "list")]
    pub(crate) code: Option<String>,
    /// List every code instead.
    #[arg(long)]
    pub(crate) list: bool,
    /// Print JSON for tools and AI agents: the code's modes, source
    /// locations, invariants, read-only probes and how to reproduce it.
    #[arg(long)]
    pub(crate) json: bool,
}

/// `ethlambda logs`' sub-commands. Each is offline and pipe-clean: it logs
/// nothing, opens no log file and writes only its product to stdout.
#[derive(Debug, clap::Subcommand)]
pub(crate) enum LogsCommand {
    /// Print `<log.dir>/node_state.json` as JSON, with its age and whether it
    /// is stale (its process stopped refreshing it without shutting down).
    /// The file is read through the directory's descriptor: a symbolic link
    /// or a FIFO is refused, never followed or waited on.
    State {
        /// The `--log.dir` the process wrote to.
        #[arg(long = "log-dir", value_name = "DIR")]
        log_dir: PathBuf,
    },
    /// Summarize the logs within a token budget: clustered errors and
    /// warnings with file:line pointers, flight recorder dumps, milestones,
    /// block import and Engine API latency, chain head and finality progress.
    #[command(group = clap::ArgGroup::new("source").required(true).multiple(false))]
    Digest {
        /// The `--log.dir` the process wrote to.
        #[arg(long = "log-dir", value_name = "DIR", group = "source")]
        log_dir: Option<PathBuf>,
        /// Read one log file instead of a log directory.
        #[arg(long = "file", value_name = "FILE", group = "source")]
        file: Option<PathBuf>,
        /// Only events from this point: a duration back from the newest line
        /// (`30s`, `15m`, `2h`, `7d`) or an RFC 3339 time
        /// (`2026-12-14T18:00:00Z`, or with an offset such as `-03:00`).
        #[arg(long, value_name = "SINCE", value_parser = parse_since)]
        since: Option<SinceFilter>,
        /// What to put first.
        #[arg(long, value_name = "FOCUS", default_value = "all", value_parser = digest_focus_parser())]
        focus: DigestFocus,
        /// Output format.
        #[arg(long, value_name = "FORMAT", default_value = "markdown", value_parser = digest_format_parser())]
        format: DigestFormat,
        /// Token budget ceiling, enforced through the byte-level BPE upper
        /// bound (one UTF-8 byte is at most one token): 400 to 128000.
        #[arg(long, value_name = "TOKENS", default_value_t = DEFAULT_BUDGET_TOKENS, value_parser = parse_budget)]
        budget: usize,
    },
    /// Compare two runs' logs: identity, sync stages, chain progress, block
    /// import and Engine API latency, diagnostic codes and where B first
    /// parts from A.
    Diff {
        /// The baseline run: a log directory or a log file.
        #[arg(value_name = "RUN_A")]
        run_a: PathBuf,
        /// The run compared with it: a log directory or a log file.
        #[arg(value_name = "RUN_B")]
        run_b: PathBuf,
        /// Output format.
        #[arg(long, value_name = "FORMAT", default_value = "markdown", value_parser = diff_format_parser())]
        format: DiffFormat,
        /// Token budget ceiling, enforced through the byte-level BPE upper
        /// bound (one UTF-8 byte is at most one token): 400 to 128000.
        #[arg(long, value_name = "TOKENS", default_value_t = DEFAULT_BUDGET_TOKENS, value_parser = parse_budget)]
        budget: usize,
    },
    /// Serve read-only tools over the log directory to AI agents: the Model
    /// Context Protocol (JSON-RPC 2.0) over stdin and stdout, until stdin
    /// ends.
    Mcp {
        /// The `--log.dir` the process wrote to.
        #[arg(long = "log-dir", value_name = "DIR")]
        log_dir: PathBuf,
    },
}

fn parse_since(text: &str) -> Result<SinceFilter, String> {
    SinceFilter::parse(text)
}

/// A token budget the log tools support; anything else is refused, never
/// silently raised or lowered.
fn parse_budget(text: &str) -> Result<usize, String> {
    text.trim()
        .parse::<usize>()
        .ok()
        .filter(|budget| (MIN_BUDGET_TOKENS..=MAX_BUDGET_TOKENS).contains(budget))
        .ok_or_else(|| {
            format!(
                "the budget must be a number of tokens from {MIN_BUDGET_TOKENS} to {MAX_BUDGET_TOKENS}"
            )
        })
}

/// The names `--focus` takes, with their aliases.
fn digest_focus_parser() -> impl clap::builder::TypedValueParser<Value = DigestFocus> {
    use clap::builder::{PossibleValue, PossibleValuesParser, TypedValueParser};

    let alias = |name: &'static str| match name {
        "incidents" => Some("errors"),
        "validator" => Some("val"),
        "signing" => Some("sign"),
        "storage" => Some("store"),
        _ => None,
    };
    let values = DigestFocus::NAMES.iter().map(move |name| {
        let value = PossibleValue::new(*name);
        match alias(name) {
            Some(alias) => value.alias(alias),
            None => value,
        }
    });
    PossibleValuesParser::new(values).try_map(|name| name.parse::<DigestFocus>())
}

/// The names `logs digest --format` takes: `md` and `tsv` as aliases.
fn digest_format_parser() -> impl clap::builder::TypedValueParser<Value = DigestFormat> {
    use clap::builder::{PossibleValue, PossibleValuesParser, TypedValueParser};

    PossibleValuesParser::new([
        PossibleValue::new("markdown").alias("md"),
        PossibleValue::new("json"),
        PossibleValue::new("columnar").alias("tsv"),
    ])
    .try_map(|name| name.parse::<DigestFormat>())
}

/// The names `logs diff --format` takes: `md` and `tsv` as aliases.
fn diff_format_parser() -> impl clap::builder::TypedValueParser<Value = DiffFormat> {
    use clap::builder::{PossibleValue, PossibleValuesParser, TypedValueParser};

    PossibleValuesParser::new([
        PossibleValue::new("markdown").alias("md"),
        PossibleValue::new("json"),
        PossibleValue::new("columnar").alias("tsv"),
    ])
    .try_map(|name| name.parse::<DiffFormat>())
}

/// Parse the process arguments, exiting the way clap does on a parse error,
/// `--help` or `--version`.
pub(crate) fn parse() -> Command {
    try_parse_from(std::env::args_os()).unwrap_or_else(|err| err.exit())
}

pub(crate) fn try_parse_from<I>(args: I) -> Result<Command, clap::Error>
where
    I: IntoIterator,
    I::Item: Into<OsString>,
{
    Cli::try_parse_from(inject_default_subcommand(args)).map(|cli| cli.command)
}

/// Rewrite argv so a bare flag list names the default sub-command.
///
/// Split out from [`try_parse_from`] so the rule can be tested on the tokens
/// themselves: what a parsed [`Command`] shows is which sub-command won, not
/// which tokens reached clap untouched, and the second is what every existing
/// caller depends on.
pub(crate) fn inject_default_subcommand<I, T>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let mut args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    if let Some(token) = default_subcommand(&args) {
        args.insert(1, token.into());
    }
    args
}

/// The sub-command to insert, if the arguments do not name one.
///
/// Neither sub-command declares a positional argument, so the first token after
/// the program name is either a flag or a sub-command — a flag *value* never
/// lands there and is never mistaken for one. A leading flag therefore means
/// the flat node form, and gets `node` inserted ahead of it; a bare invocation
/// is left alone so clap prints its own "requires a subcommand" help.
fn default_subcommand(args: &[OsString]) -> Option<&'static str> {
    let first = args.get(1)?.to_str()?;
    (!EXPLICIT.contains(&first)).then_some(NODE)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use clap::error::ErrorKind;

    use super::*;

    /// The flat invocation shape used by the Dockerfile, lean-quickstart, the
    /// hive shim and the devnet skills. It must keep parsing unchanged.
    const FLAT: &[&str] = &[
        "ethlambda",
        "--genesis",
        "config.yaml",
        "--validators",
        "annotated_validators.yaml",
        "--bootnodes",
        "nodes.yaml",
        "--validator-config",
        "validator-config.yaml",
        "--hash-sig-keys-dir",
        "hash-sig-keys/",
        "--node-key",
        "node.key",
        "--node-id",
        "ethlambda_0",
        "--gossipsub-port",
        "9001",
        "--is-aggregator",
    ];

    /// `FLAT` with an explicit `node` sub-command token.
    fn with_node_token() -> Vec<&'static str> {
        let mut args = vec!["ethlambda", NODE];
        args.extend_from_slice(&FLAT[1..]);
        args
    }

    fn node_options(args: &[&str]) -> NodeOptions {
        match try_parse_from(args.iter().map(OsString::from)).expect("invocation parses") {
            Command::Node(options) => options,
            other => panic!("expected a node invocation, got {other:?}"),
        }
    }

    /// `validator` must be in `EXPLICIT`. Without it, `default_subcommand`
    /// inserts `node` ahead of the first token and the invocation parses as
    /// `ethlambda node validator`, which fails with a confusing message about
    /// node flags rather than about the validator.
    #[test]
    fn the_validator_subcommand_is_not_given_a_default() {
        let args = [
            "ethlambda",
            "validator",
            "--beacon-nodes",
            "http://localhost:5052",
            "--validators-dir",
            "/tmp/validators",
            "--secrets-dir",
            "/tmp/secrets",
        ];
        let command = try_parse_from(args.iter().map(OsString::from)).expect("invocation parses");
        let options = match command {
            Command::Validator(options) => options,
            other => panic!("expected a validator invocation, got {other:?}"),
        };
        assert_eq!(options.beacon_nodes, vec!["http://localhost:5052"]);
        assert_eq!(options.validators_dir, PathBuf::from("/tmp/validators"));
    }

    /// `voluntary-exit` is a command of its own, so it takes only its own
    /// flags and the validator client's required ones are not asked of it.
    #[test]
    fn voluntary_exit_parses_as_its_own_sub_command() {
        let args = [
            "ethlambda",
            VOLUNTARY_EXIT,
            "--keystore",
            "/tmp/keystore.json",
            "--password-file",
            "/tmp/password",
            "--beacon-node",
            "http://localhost:5052",
            "--presign",
            "--epoch",
            "123",
        ];
        let command = try_parse_from(args.iter().map(OsString::from)).expect("invocation parses");
        let Command::VoluntaryExit(exit) = command else {
            panic!("expected a voluntary-exit invocation, got {command:?}");
        };
        assert_eq!(exit.keystore, PathBuf::from("/tmp/keystore.json"));
        assert_eq!(exit.password_file, PathBuf::from("/tmp/password"));
        assert_eq!(exit.beacon_node, "http://localhost:5052");
        assert_eq!(exit.epoch, Some(123));
        assert!(exit.presign);
        assert!(!exit.no_confirmation);
        assert!(!exit.no_wait);
    }

    /// The historical flat form must keep working, unchanged.
    #[test]
    fn the_flat_node_form_still_parses_after_adding_validator() {
        let options = node_options(FLAT);
        assert_eq!(options.lean.node_id, "ethlambda_0");
    }

    #[test]
    fn flat_invocation_parses_unchanged() {
        let options = node_options(FLAT);
        assert_eq!(options.lean.genesis, PathBuf::from("config.yaml"));
        assert_eq!(
            options.lean.hash_sig_keys_dir,
            PathBuf::from("hash-sig-keys/")
        );
        assert_eq!(options.lean.node_id, "ethlambda_0");
        assert_eq!(options.common.gossipsub_port, 9001);
        assert!(options.lean.is_aggregator);
        // Still one file path: only `beacon`'s `--bootnodes` became a list.
        assert_eq!(options.lean.bootnodes, Some(PathBuf::from("nodes.yaml")));
    }

    #[test]
    fn node_sub_command_accepts_the_same_flags_as_the_flat_form() {
        let flat = node_options(FLAT);
        let scoped = node_options(&with_node_token());
        // Compared through `Debug`, which the derive prints field by field,
        // because `NodeOptions` derives no `PartialEq` — and deriving one for
        // a test would touch the parser this module deliberately leaves alone.
        assert_eq!(format!("{flat:?}"), format!("{scoped:?}"));
    }

    #[test]
    fn a_flag_value_of_node_is_not_taken_for_the_sub_command() {
        let mut args: Vec<&str> = FLAT.to_vec();
        let value = args
            .iter()
            .position(|arg| *arg == "ethlambda_0")
            .expect("node id value present");
        args[value] = NODE;
        assert_eq!(node_options(&args).lean.node_id, NODE);
    }

    #[test]
    fn a_node_token_after_the_flags_is_still_rejected() {
        // The default is inserted at the front or not at all, so a later token
        // stays the stray positional argument it has always been.
        let mut args: Vec<&str> = FLAT.to_vec();
        args.push(NODE);
        let err = try_parse_from(args.iter().map(OsString::from))
            .expect_err("a trailing token must not be swallowed");
        assert_eq!(err.kind(), ErrorKind::UnknownArgument);
    }

    #[test]
    fn a_second_node_token_is_rejected_by_clap() {
        let mut args = with_node_token();
        args.insert(1, NODE);
        let err = try_parse_from(args.iter().map(OsString::from))
            .expect_err("only one sub-command is accepted");
        assert_eq!(err.kind(), ErrorKind::UnknownArgument);
    }

    #[test]
    fn missing_required_flag_keeps_the_clap_error_in_both_forms() {
        // `--genesis config.yaml` dropped from the front of the flag list.
        let flat: Vec<&str> = std::iter::once("ethlambda")
            .chain(FLAT[3..].iter().copied())
            .collect();
        let mut scoped = vec!["ethlambda", NODE];
        scoped.extend_from_slice(&flat[1..]);

        for args in [flat, scoped] {
            let err = try_parse_from(args.iter().map(OsString::from))
                .expect_err("a missing required flag must error");
            assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
        }
    }

    /// Parse `beacon` with the given extra flags and return the custody count.
    fn beacon_custody_group_count(extra: &[&str]) -> Result<u64, clap::Error> {
        let mut args = vec!["ethlambda", BEACON];
        args.extend_from_slice(extra);
        match try_parse_from(args.iter().map(OsString::from))? {
            Command::Beacon(options) => Ok(options.mainnet.effective_custody_group_count()),
            other => panic!("`beacon` must parse as Command::Beacon, got {other:?}"),
        }
    }

    #[test]
    fn the_custody_group_count_defaults_to_the_specifications_floor() {
        // The default is what every node must custody anyway, so an operator
        // who passes nothing advertises exactly what this node did before the
        // flag existed.
        assert_eq!(
            beacon_custody_group_count(&[]).expect("no flag is a valid invocation"),
            ethlambda_types::beacon::constants::CUSTODY_REQUIREMENT
        );
    }

    #[test]
    fn a_supernodes_custody_group_count_is_accepted() {
        assert_eq!(
            beacon_custody_group_count(&["--custody-group-count", "128"])
                .expect("the whole custody space is a valid choice"),
            ethlambda_types::beacon::constants::NUMBER_OF_CUSTODY_GROUPS
        );
    }

    #[test]
    fn the_supernode_flag_custodies_every_group() {
        assert_eq!(
            beacon_custody_group_count(&["--supernode"]).expect("a valid invocation"),
            ethlambda_types::beacon::constants::NUMBER_OF_CUSTODY_GROUPS
        );
    }

    /// `--supernode` already names the count, so naming one beside it, any
    /// one, is a usage error rather than a silent choice between them.
    #[test]
    fn the_supernode_flag_and_a_custody_group_count_do_not_combine() {
        for count in ["4", "64", "128"] {
            let err = beacon_custody_group_count(&["--supernode", "--custody-group-count", count])
                .expect_err("the two flags conflict");
            assert_eq!(err.kind(), ErrorKind::ArgumentConflict, "for {count}");
        }
    }

    #[test]
    fn a_custody_group_count_outside_the_specifications_range_is_refused() {
        // Below the floor this node would advertise less than the spec
        // requires of it, and above the ceiling it would name custody groups
        // that do not exist. Both are rejected at parse time rather than
        // clamped, because silently serving a different set than the operator
        // asked for is the failure that would be hardest to notice.
        for bad in ["3", "0", "129"] {
            let err = beacon_custody_group_count(&["--custody-group-count", bad])
                .expect_err("a count outside the range must not start a node");
            assert_eq!(err.kind(), ErrorKind::ValueValidation, "for {bad}");
        }
    }

    #[test]
    fn the_import_workload_parses_both_phases() {
        let fetch = try_parse_from([
            "ethlambda",
            "benchmark",
            "import",
            "fetch",
            "--url",
            "http://127.0.0.1:5052",
            "--from",
            "100",
            "--to",
            "200",
            "--corpus",
            "/tmp/c",
        ])
        .expect("fetch parses");
        assert!(matches!(fetch, Command::Benchmark(_)));

        let replay = try_parse_from([
            "ethlambda",
            "benchmark",
            "import",
            "replay",
            "--corpus",
            "/tmp/c",
            "--data-dir",
            "/tmp/d",
        ])
        .expect("replay parses");
        assert!(matches!(replay, Command::Benchmark(_)));
    }

    #[test]
    fn bare_invocation_asks_for_a_sub_command() {
        // Nothing to default: clap prints the top-level help, which lists the
        // sub-commands, rather than a missing-argument list for one of them.
        let err = try_parse_from(["ethlambda"].iter().map(OsString::from))
            .expect_err("an argument-less invocation must not start a node");
        assert_eq!(
            err.kind(),
            ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
        assert_ne!(err.exit_code(), 0, "a bare invocation must not exit 0");
    }

    #[test]
    fn help_and_version_stay_top_level_flags() {
        // `ethereum/hive` builds its ethlambda image by piping
        // `ethlambda --version` into a file, with and without flags in front.
        let mut version_after_flags: Vec<&str> = FLAT.to_vec();
        version_after_flags.push("--version");

        for (args, expected) in [
            (vec!["ethlambda", "--help"], ErrorKind::DisplayHelp),
            (vec!["ethlambda", "--version"], ErrorKind::DisplayVersion),
            (version_after_flags, ErrorKind::DisplayVersion),
        ] {
            let err = try_parse_from(args.iter().map(OsString::from))
                .expect_err("help and version short-circuit parsing");
            assert_eq!(err.kind(), expected);
        }
    }

    #[test]
    fn version_output_is_identical_for_every_form() {
        // `--version` moved from the node options to the top-level command, so
        // pin that it still prints one string: `ethereum/hive` records this
        // output as the client version.
        let mut after_flags: Vec<&str> = FLAT.to_vec();
        after_flags.push("--version");
        let printed: Vec<String> = [
            vec!["ethlambda", "--version"],
            vec!["ethlambda", NODE, "--version"],
            after_flags,
        ]
        .into_iter()
        .map(|args| {
            try_parse_from(args.iter().map(OsString::from))
                .expect_err("--version short-circuits parsing")
                .to_string()
        })
        .collect();
        assert_eq!(printed[0], printed[1]);
        assert_eq!(printed[0], printed[2]);
    }

    /// Every sub-command token has to be in `EXPLICIT`, or the default is
    /// inserted ahead of it and `ethlambda keygen ...` parses as
    /// `ethlambda node keygen ...`, which fails on a stray positional.
    #[test]
    fn sub_command_tokens_do_not_get_the_default_inserted() {
        for token in [
            NODE,
            BEACON,
            BENCHMARK,
            REPLAY_ERA,
            VALIDATOR,
            VOLUNTARY_EXIT,
            SLASHING_PROTECTION,
            KEYGEN,
            EXPLAIN,
            LOGS,
        ] {
            let args = [OsString::from("ethlambda"), OsString::from(token)];
            assert_eq!(
                default_subcommand(&args),
                None,
                "`{token}` must be recognised as a sub-command"
            );
        }
    }

    /// Every sub-command clap knows, read from clap itself, is in `EXPLICIT`,
    /// and `EXPLICIT` names no sub-command clap does not know. A sub-command
    /// added to `Command` without its token would get `node` inserted ahead of
    /// it and be unreachable from the command line.
    #[test]
    fn explicit_lists_exactly_the_sub_commands_clap_knows() {
        use clap::CommandFactory as _;

        let command = Cli::command();
        let mut names: Vec<&str> = command
            .get_subcommands()
            .map(clap::Command::get_name)
            .collect();
        // clap's own `help` sub-command is generated at build time.
        names.push("help");
        for name in &names {
            assert!(
                EXPLICIT.contains(name),
                "`{name}` is a sub-command but not in EXPLICIT"
            );
        }
        for token in EXPLICIT.iter().filter(|token| !token.starts_with('-')) {
            assert!(
                names.contains(token),
                "`{token}` is in EXPLICIT but not a sub-command"
            );
        }
        // The flags in EXPLICIT are clap's own.
        let flags: Vec<&&str> = EXPLICIT
            .iter()
            .filter(|token| token.starts_with('-'))
            .collect();
        assert_eq!(flags, [&"-h", &"--help", &"-V", &"--version"]);
    }

    #[test]
    fn explain_parses_a_code_or_the_list() {
        let parse = |args: &[&str]| try_parse_from(args.iter().map(OsString::from));
        let Ok(Command::Explain(options)) = parse(&["ethlambda", "explain", "w-el-001"]) else {
            panic!("explain with a code parses");
        };
        assert_eq!(options.code.as_deref(), Some("w-el-001"));
        assert!(!options.list && !options.json);
        let Ok(Command::Explain(options)) = parse(&["ethlambda", "explain", "--list", "--json"])
        else {
            panic!("explain --list --json parses");
        };
        assert!(options.code.is_none() && options.list && options.json);
        assert!(parse(&["ethlambda", "explain"]).is_err());
        assert!(parse(&["ethlambda", "explain", "--json"]).is_err());
        assert!(parse(&["ethlambda", "explain", "W-EL-001", "--list"]).is_err());
    }

    #[test]
    fn logs_state_needs_a_log_dir() {
        let parse = |args: &[&str]| try_parse_from(args.iter().map(OsString::from));
        let Ok(Command::Logs {
            command: LogsCommand::State { log_dir },
        }) = parse(&[
            "ethlambda",
            "logs",
            "state",
            "--log-dir",
            "/var/log/ethlambda",
        ])
        else {
            panic!("logs state parses");
        };
        assert_eq!(log_dir, PathBuf::from("/var/log/ethlambda"));
        assert!(parse(&["ethlambda", "logs", "state"]).is_err());
        assert!(parse(&["ethlambda", "logs"]).is_err());
    }

    #[test]
    fn logs_digest_reads_a_directory_or_a_file_never_both() {
        let parse = |args: &[&str]| try_parse_from(args.iter().map(OsString::from));
        let Ok(Command::Logs {
            command:
                LogsCommand::Digest {
                    log_dir,
                    file,
                    since,
                    focus,
                    format,
                    budget,
                },
        }) = parse(&[
            "ethlambda",
            "logs",
            "digest",
            "--log-dir",
            "/var/log/ethlambda",
        ])
        else {
            panic!("logs digest parses");
        };
        assert_eq!(log_dir, Some(PathBuf::from("/var/log/ethlambda")));
        assert_eq!(file, None);
        assert_eq!(since, None);
        assert_eq!(focus, DigestFocus::All);
        assert_eq!(format, DigestFormat::Markdown);
        assert_eq!(budget, DEFAULT_BUDGET_TOKENS);

        let Ok(Command::Logs {
            command:
                LogsCommand::Digest {
                    log_dir,
                    file,
                    since,
                    focus,
                    format,
                    budget,
                },
        }) = parse(&[
            "ethlambda",
            "logs",
            "digest",
            "--file",
            "/tmp/ethlambda_beacon_1.log",
            "--since",
            "2h",
            "--focus",
            "val",
            "--format",
            "tsv",
            "--budget",
            "400",
        ])
        else {
            panic!("logs digest with a file parses");
        };
        assert_eq!(log_dir, None);
        assert_eq!(file, Some(PathBuf::from("/tmp/ethlambda_beacon_1.log")));
        assert_eq!(
            since,
            Some(SinceFilter::Relative(std::time::Duration::from_secs(7_200)))
        );
        assert_eq!(focus, DigestFocus::Validator);
        assert_eq!(format, DigestFormat::Columnar);
        assert_eq!(budget, MIN_BUDGET_TOKENS);

        for focus in DigestFocus::NAMES
            .iter()
            .chain(&["errors", "sign", "store"])
        {
            assert!(
                parse(&[
                    "ethlambda",
                    "logs",
                    "digest",
                    "--log-dir",
                    "d",
                    "--focus",
                    focus
                ])
                .is_ok(),
                "{focus}"
            );
        }
        // One source, and only one.
        assert!(parse(&["ethlambda", "logs", "digest"]).is_err());
        assert!(
            parse(&[
                "ethlambda",
                "logs",
                "digest",
                "--log-dir",
                "d",
                "--file",
                "f"
            ])
            .is_err()
        );
        // Out-of-range budgets and unknown names are refused, never adjusted.
        for (flag, value) in [
            ("--budget", "399"),
            ("--budget", "128001"),
            ("--budget", "-1"),
            ("--budget", "lots"),
            ("--focus", "mempool"),
            ("--format", "xml"),
            ("--since", "yesterday"),
        ] {
            let error = parse(&["ethlambda", "logs", "digest", "--log-dir", "d", flag, value])
                .expect_err(value);
            assert_ne!(error.kind(), ErrorKind::DisplayHelp, "{flag} {value}");
        }
        assert!(
            parse(&[
                "ethlambda",
                "logs",
                "digest",
                "--log-dir",
                "d",
                "--budget",
                "128000"
            ])
            .is_ok()
        );
    }

    #[test]
    fn logs_diff_takes_two_runs() {
        let parse = |args: &[&str]| try_parse_from(args.iter().map(OsString::from));
        let Ok(Command::Logs {
            command:
                LogsCommand::Diff {
                    run_a,
                    run_b,
                    format,
                    budget,
                },
        }) = parse(&[
            "ethlambda",
            "logs",
            "diff",
            "run-a",
            "run-b/ethlambda_beacon_1.log",
            "--format",
            "json",
            "--budget",
            "1000",
        ])
        else {
            panic!("logs diff parses");
        };
        assert_eq!(run_a, PathBuf::from("run-a"));
        assert_eq!(run_b, PathBuf::from("run-b/ethlambda_beacon_1.log"));
        assert_eq!(format, DiffFormat::Json);
        assert_eq!(budget, 1_000);
        let Ok(Command::Logs {
            command: LogsCommand::Diff { format, budget, .. },
        }) = parse(&["ethlambda", "logs", "diff", "a", "b"])
        else {
            panic!("logs diff with defaults parses");
        };
        assert_eq!(
            (format, budget),
            (DiffFormat::Markdown, DEFAULT_BUDGET_TOKENS)
        );
        for name in ["columnar", "tsv"] {
            let Ok(Command::Logs {
                command: LogsCommand::Diff { format, .. },
            }) = parse(&["ethlambda", "logs", "diff", "a", "b", "--format", name])
            else {
                panic!("logs diff --format {name} parses");
            };
            assert_eq!(format, DiffFormat::Columnar, "{name}");
        }
        assert!(parse(&["ethlambda", "logs", "diff", "a"]).is_err());
        assert!(parse(&["ethlambda", "logs", "diff", "a", "b", "--format", "xml"]).is_err());
        assert!(parse(&["ethlambda", "logs", "diff", "a", "b", "--budget", "100"]).is_err());
    }

    #[test]
    fn logs_mcp_needs_a_log_dir() {
        let parse = |args: &[&str]| try_parse_from(args.iter().map(OsString::from));
        let Ok(Command::Logs {
            command: LogsCommand::Mcp { log_dir },
        }) = parse(&[
            "ethlambda",
            "logs",
            "mcp",
            "--log-dir",
            "/var/log/ethlambda",
        ])
        else {
            panic!("logs mcp parses");
        };
        assert_eq!(log_dir, PathBuf::from("/var/log/ethlambda"));
        assert!(parse(&["ethlambda", "logs", "mcp"]).is_err());
        assert!(parse(&["ethlambda", "logs", "mcp", "--log-dir", "d", "--port", "1"]).is_err());
    }

    #[test]
    fn slashing_protection_parses_as_its_own_sub_command() {
        let args = [
            "ethlambda",
            SLASHING_PROTECTION,
            "export",
            "--validators-dir",
            "/tmp/validators",
            "--pubkeys",
            "0xaa,0xbb",
            "out.json",
        ];
        match try_parse_from(args.iter().map(OsString::from)).expect("parses") {
            Command::SlashingProtection(options) => match options.action {
                crate::slashing_protection::Action::Export { pubkeys, file, .. } => {
                    assert_eq!(pubkeys, vec!["0xaa", "0xbb"]);
                    assert_eq!(file, PathBuf::from("out.json"));
                }
                other => panic!("expected an export, got {other:?}"),
            },
            other => panic!("expected a slashing-protection invocation, got {other:?}"),
        }
    }

    #[test]
    fn keygen_parses_as_its_own_sub_command() {
        let args = [
            "ethlambda",
            KEYGEN,
            "--num-validators",
            "4",
            "--output-dir",
            "keys",
        ];
        match try_parse_from(args.iter().map(OsString::from)).expect("keygen parses") {
            Command::Keygen(_) => {}
            other => panic!("expected a keygen invocation, got {other:?}"),
        }
    }

    /// The output directory is the only thing keygen cannot guess, so a bare
    /// `keygen --output-dir` has to parse. The default it lands on is asserted
    /// through `Debug`, as the node options are above, rather than by widening
    /// the parser's fields for a test.
    #[test]
    fn keygen_defaults_to_a_single_validator() {
        let args = ["ethlambda", KEYGEN, "--output-dir", "keys"];
        match try_parse_from(args.iter().map(OsString::from)).expect("keygen parses") {
            Command::Keygen(options) => {
                assert!(
                    format!("{options:?}").contains("num_validators: 1"),
                    "{options:?}"
                );
            }
            other => panic!("expected a keygen invocation, got {other:?}"),
        }
    }

    /// `--num-validators 0` would write a manifest with no validators in it,
    /// which a genesis generator then sums to a zero validator count.
    #[test]
    fn keygen_rejects_an_empty_validator_set() {
        let args = [
            "ethlambda",
            KEYGEN,
            "--num-validators",
            "0",
            "--output-dir",
            "keys",
        ];
        let err = try_parse_from(args.iter().map(OsString::from))
            .expect_err("zero validators must be rejected");
        assert_eq!(err.kind(), ErrorKind::ValueValidation);
    }

    #[test]
    fn help_lists_the_sub_commands() {
        // Listed by clap itself, because they are real sub-commands.
        let err = try_parse_from(["ethlambda", "--help"].iter().map(OsString::from))
            .expect_err("--help short-circuits parsing");
        assert!(err.to_string().contains(NODE), "{err}");
    }

    /// Render an injector result for comparison against a plain string list.
    fn as_strings(args: &[OsString]) -> Vec<&str> {
        args.iter()
            .map(|arg| arg.to_str().expect("test argv is utf-8"))
            .collect()
    }

    /// The contract every existing caller depends on: the Docker ENTRYPOINT,
    /// lean-quickstart's ethlambda-cmd.sh, the Hive client shim,
    /// preview-config.nix, and the devnet-runner `docker run` blocks all pass
    /// bare flags with no subcommand.
    #[test]
    fn bare_flags_get_the_node_subcommand() {
        let args = inject_default_subcommand(["ethlambda", "--genesis", "config.yaml"]);
        assert_eq!(
            as_strings(&args),
            ["ethlambda", "node", "--genesis", "config.yaml"]
        );
    }

    #[test]
    fn an_explicit_node_subcommand_is_left_alone() {
        let args = inject_default_subcommand(["ethlambda", "node", "--genesis", "config.yaml"]);
        assert_eq!(
            as_strings(&args),
            ["ethlambda", "node", "--genesis", "config.yaml"]
        );
    }

    #[test]
    fn an_explicit_beacon_subcommand_is_left_alone() {
        let args = inject_default_subcommand([
            "ethlambda",
            "beacon",
            "--checkpoint-sync-url",
            "https://checkpointz.example",
        ]);
        assert_eq!(
            as_strings(&args),
            [
                "ethlambda",
                "beacon",
                "--checkpoint-sync-url",
                "https://checkpointz.example"
            ]
        );
    }

    #[test]
    fn the_generated_help_subcommand_is_left_alone() {
        // clap adds a `help` subcommand of its own as soon as subcommands
        // exist. Injecting ahead of it would turn `ethlambda help beacon` into
        // `ethlambda lean help beacon`, which prints the wrong page.
        let args = inject_default_subcommand(["ethlambda", "help", "beacon"]);
        assert_eq!(as_strings(&args), ["ethlambda", "help", "beacon"]);
    }

    #[test]
    fn help_and_version_flags_are_left_alone() {
        // These four belong to the top-level command. `--version` is not
        // propagated to subcommands, so injecting would turn it into an
        // "unexpected argument" error.
        for flag in ["-h", "--help", "-V", "--version"] {
            let args = inject_default_subcommand(["ethlambda", flag]);
            assert_eq!(
                as_strings(&args),
                ["ethlambda", flag],
                "{flag} must reach the top-level command"
            );
        }
    }

    #[test]
    fn an_argv_with_only_the_program_name_is_left_alone() {
        // A bare `ethlambda` then prints clap's subcommand listing, which is
        // the right answer now that there are two chains to choose from.
        // Nothing regresses: today's binary already exits non-zero there,
        // because --genesis and six other flags are required.
        let args = inject_default_subcommand(["ethlambda"]);
        assert_eq!(as_strings(&args), ["ethlambda"]);
    }

    #[test]
    fn an_empty_argv_is_left_alone() {
        // `execve` can hand a process an argv with no program name at all.
        // Indexing instead of checking would panic here.
        let args = inject_default_subcommand(Vec::<&str>::new());
        assert!(args.is_empty());
    }

    #[test]
    fn a_leading_double_dash_gets_the_node_subcommand() {
        // `--` is not special-cased: it is not a subcommand name, so it takes
        // the default like any other first token. Neither subcommand accepts
        // positional arguments, so this argv is an error either way; the
        // injection only decides which command the error names.
        let args = inject_default_subcommand(["ethlambda", "--", "--genesis"]);
        assert_eq!(as_strings(&args), ["ethlambda", "node", "--", "--genesis"]);
    }

    #[test]
    fn a_help_flag_after_the_first_argument_is_not_special() {
        // Only the first argument is classified, so this `--help` is the node sub-command's.
        let args = inject_default_subcommand(["ethlambda", "--genesis", "config.yaml", "--help"]);
        assert_eq!(
            as_strings(&args),
            ["ethlambda", "node", "--genesis", "config.yaml", "--help"]
        );
    }
}
