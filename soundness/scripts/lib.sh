# Shared by soundness/verify.sh and soundness/planted/run.sh. Sourced, not run.
#
# Written for bash 3.2 (macOS's /bin/bash) as well as Linux bash: no
# associative arrays, no `mapfile`, no `${var,,}`.

# The test profile the Makefile's `test` targets use: release-grade opt-level,
# which signature verification needs, without LTO.
SOUNDNESS_PROFILE="release-fast"
# Only planted/run.sh sets this, after sourcing this file: one inherited from the
# caller would change what every registered test is built with.
SOUNDNESS_CARGO_ARGS=""

# Run the registry tool of the checkout at $1 with the remaining arguments.
# Built from that checkout's own sources, so a disposable worktree reads its
# own registry.
soundness_registry() {
    local checkout="$1"
    shift
    (cd "$checkout" && cargo run --quiet --locked --manifest-path soundness/Cargo.toml \
        --profile "$SOUNDNESS_PROFILE" --bin soundness-registry -- "$@")
}

# Sum libtest's "N passed; M failed" over a log: prints "passed failed
# summaries", where summaries is how many `test result:` lines there were (0
# when nothing ran, for instance because the build failed).
soundness_test_counts() {
    local log="$1"
    awk '
        /^test result: / {
            summaries++
            for (i = 1; i <= NF; i++) {
                if ($(i + 1) ~ /^passed;?$/) passed += $i
                if ($(i + 1) ~ /^failed;?$/) failed += $i
            }
        }
        END { printf "%d %d %d\n", passed, failed, summaries }
    ' "$log"
}

# How many words its arguments split into: `soundness_count_words $list`.
soundness_count_words() {
    echo $#
}

# Run one test group of the plan in the checkout at $1, by exact name, with
# its output in the log file $2. Remaining arguments: crate, target (`lib`,
# `bin:<name>` or `test:<name>`), then the test names. Returns cargo's exit
# status, 124 when SOUNDNESS_TEST_TIMEOUT (seconds) ran out, where `timeout`
# exists. SOUNDNESS_CARGO_ARGS, a word list, replaces the `--profile` it builds
# with.
#
# Stdin is /dev/null: callers run this inside `while read` loops over the plan,
# and nothing under cargo may eat the plan's remaining lines.
soundness_run_group() {
    local checkout="$1" log="$2" krate="$3" target="$4"
    shift 4
    local target_args=() limit=()
    case "$target" in
        lib) target_args=(--lib) ;;
        bin:?*) target_args=(--bin "${target#bin:}") ;;
        test:?*) target_args=(--test "${target#test:}") ;;
        *)
            echo "unknown test target '$target'" > "$log"
            return 2
            ;;
    esac
    if [ -n "${SOUNDNESS_TEST_TIMEOUT:-}" ] && command -v timeout > /dev/null 2>&1; then
        limit=(timeout "$SOUNDNESS_TEST_TIMEOUT")
    fi
    # `${limit[@]+...}`: under `set -u`, bash 3.2 takes expanding an empty array
    # for an unset variable.
    # `set -f`: a word of SOUNDNESS_CARGO_ARGS can hold a `*`.
    # shellcheck disable=SC2086  # SOUNDNESS_CARGO_ARGS is a word list on purpose
    (set -f && cd "$checkout" && ${limit[@]+"${limit[@]}"} cargo test --locked \
        ${SOUNDNESS_CARGO_ARGS:---profile $SOUNDNESS_PROFILE} -p "$krate" "${target_args[@]}" -- --exact "$@") \
        > "$log" 2>&1 < /dev/null
}
