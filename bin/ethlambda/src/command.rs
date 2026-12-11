//! Sub-command definition and dispatch.
//!
//! `node`, `beacon`, `benchmark`, `validator` and `keygen` are ordinary clap
//! sub-commands, so clap owns their help, usage lines and error messages. The
//! one thing clap cannot express is a *default* sub-command, and the node
//! needs one: the Dockerfile, lean-quickstart, the hive shim and the devnet
//! skills all invoke the binary as a bare list of node flags, from before
//! there was anything else to run. That form keeps working because a missing
//! sub-command is filled in as `node` before parsing — see
//! [`default_subcommand`].

use std::ffi::OsString;

use clap::Parser;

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

    /// `node`, `beacon` and `validator` all take `--log-level`, and only the
    /// five level names.
    #[test]
    fn the_long_running_sub_commands_take_a_log_level() {
        let validator = "validator --beacon-nodes http://x --validators-dir v --secrets-dir s";
        let node = with_node_token()[1..].join(" ");
        for sub_command in [node.as_str(), "beacon", validator] {
            let parse = |level| {
                let args = format!("ethlambda {sub_command} --log-level {level}");
                try_parse_from(args.split(' ').map(OsString::from))
            };
            let level = match parse("debug").expect("a level name parses") {
                Command::Node(options) => options.common.log_level,
                Command::Beacon(options) => options.common.log_level,
                Command::Validator(options) => options.log_level,
                other => panic!("unexpected sub-command: {other:?}"),
            };
            assert_eq!(level.as_deref(), Some("debug"), "for {sub_command}");
            let err = parse("verbose").expect_err("not a level name");
            assert_eq!(err.kind(), ErrorKind::InvalidValue, "for {sub_command}");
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
            VALIDATOR,
            VOLUNTARY_EXIT,
            SLASHING_PROTECTION,
            KEYGEN,
        ] {
            let args = [OsString::from("ethlambda"), OsString::from(token)];
            assert_eq!(
                default_subcommand(&args),
                None,
                "`{token}` must be recognised as a sub-command"
            );
        }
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
