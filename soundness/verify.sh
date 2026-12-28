#!/usr/bin/env bash
# Run ethlambda's soundness gates.
#
#   soundness/verify.sh [--structural | --invariants | --planted | --full]
#
# --structural   make lint (inert paths, decoder nesting limits, the four
#                clippy passes); fmt and clippy of soundness/; the soundness
#                crate's own tests (the drift guard); lockfile parity; the
#                soundness crate's feature graph; the roadmap's registry
#                table; the EthLib references and vectors; the beacon
#                spec-ref anchors.
# --invariants   every test the registry names for an enforced invariant, by
#                exact name: each group must run exactly the tests it names and
#                all must pass, and each invariant at least its min_executed;
#                then the update ranking vector test once more under the
#                minimal preset, so both presets' vectors are checked.
# --planted      soundness/planted/run.sh: every planted patch must be killed.
# --full         (default) all of the above, plus the fuzz corpus replay.
#
# Fails at the first gate that fails. CARGO_TARGET_DIR is honoured, except by
# --planted, which builds in a target directory of its own (see
# planted/run.sh); SOUNDNESS_TEST_TIMEOUT (seconds) bounds each test run where
# `timeout` exists. SKIP_SPEC_REFS=1 skips the spec-ref gate (it downloads the
# pinned consensus-specs tarball); a skipped gate is reported as skipped.
# ETHLIB_ROOT=<EthLib checkout> also checks every EthLib reference and the
# transliteration behind ethlib_vectors.txt against that checkout, which must
# be at the commit ethlib_manifest.toml pins, with every file read byte for
# byte its blob there (ETHLIB_ALLOW_COMMIT_MISMATCH=1 only warns when HEAD is
# another commit, and relaxes nothing else). Without it, --structural reports
# that half as NOT RUN and still passes, since it needs a repository of its
# own; --full refuses to start. Python runs with -B and
# PYTHONDONTWRITEBYTECODE=1, so no check leaves a __pycache__ behind.
# --structural and --full need Python 3.11 or later (tomllib) and check
# python3 for it before any gate; ETHLIB_ROOT is read only by those two modes.
# The caller's GIT_DIR, GIT_WORK_TREE and the other git variables that select
# another repository, configuration or template are unset first, so the
# checkout checked is always the one this script is in.
#
# --full is the run evidence is recorded from, so it refuses anything that
# would make its result say less than it claims: a working tree with any
# change (tracked or untracked, every untracked file counted whatever
# status.showUntrackedFiles says) when it starts or when it ends, HEAD
# moving during the run, a skipped or not-run gate, ETHLIB_ROOT unset,
# ETHLIB_ALLOW_COMMIT_MISMATCH=1, a SOUNDNESS_PLANTED_REV naming another
# revision than HEAD, or SOUNDNESS_PLANTED_CARGO_ARGS set.
set -euo pipefail

# Before any git command: an exported GIT_WORK_TREE or GIT_DIR would make
# `git rev-parse --show-toplevel` below, and every gate after it, read another
# checkout than this one. The list is GIT_ENVIRONMENT_OVERRIDES in
# soundness/src/lib.rs and scripts/check_ethlib_diff.py.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY \
    GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_REPLACE_REF_BASE \
    GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM \
    GIT_TEMPLATE_DIR GIT_DEFAULT_HASH GIT_GLOB_PATHSPECS GIT_NOGLOB_PATHSPECS \
    GIT_ICASE_PATHSPECS GIT_LITERAL_PATHSPECS

# No Python run here writes bytecode next to its script: an untracked
# __pycache__ would fail --full's clean-tree check at the end.
export PYTHONDONTWRITEBYTECODE=1

# The header above, up to `set -euo pipefail`, as the usage text.
usage() {
    sed -n '2,/^set -euo pipefail$/p' "$0" | sed '$d'
}

if [ "$#" -gt 1 ]; then
    usage
    echo "ERROR: one mode at most, got $#: $*" >&2
    exit 2
fi

mode=${1:---full}
case "$mode" in
    --structural | --invariants | --planted | --full) ;;
    *)
        usage
        exit 2
        ;;
esac

# Only the modes with the EthLib gate read ETHLIB_ROOT, so a stale one cannot
# stop --invariants or --planted. Resolved before the cd below, so a path
# relative to the caller still works.
ethlib_root=""
if { [ "$mode" = --structural ] || [ "$mode" = --full ]; } && [ -n "${ETHLIB_ROOT:-}" ]; then
    if ! ethlib_root=$(cd "$ETHLIB_ROOT" 2> /dev/null && pwd); then
        echo "ERROR: ETHLIB_ROOT=$ETHLIB_ROOT is not a directory" >&2
        exit 2
    fi
fi

# The EthLib script reads its manifest with tomllib, which Python has from
# 3.11: checked here, before `make lint` and the other gates spend minutes.
if [ "$mode" = --structural ] || [ "$mode" = --full ]; then
    if ! command -v python3 > /dev/null 2>&1; then
        echo "ERROR: $mode needs python3 (3.11 or later), and there is none on PATH" >&2
        exit 1
    fi
    if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
        echo "ERROR: $mode needs Python 3.11 or later (tomllib); python3 is $(python3 --version 2>&1)" >&2
        exit 1
    fi
fi

root=$(git rev-parse --show-toplevel)
cd "$root"
# shellcheck source=scripts/lib.sh
. soundness/scripts/lib.sh

# Every change in the working tree, tracked or untracked, listing each
# untracked file whatever git's status.showUntrackedFiles is set to.
tree_changes() {
    git status --porcelain --untracked-files=all
}

head_sha=$(git rev-parse HEAD)
if [ "$mode" = --full ]; then
    changes="$(tree_changes)"
    if [ -n "$changes" ]; then
        printf '%s\n' "$changes" >&2
        echo "ERROR: --full records evidence for a commit, and the working tree has changes" >&2
        exit 1
    fi
    if [ "${SKIP_SPEC_REFS:-0}" = 1 ]; then
        echo "ERROR: --full runs every gate; unset SKIP_SPEC_REFS" >&2
        exit 1
    fi
    if [ -z "$ethlib_root" ]; then
        echo "ERROR: --full runs every gate, the EthLib checkout checks among them; set ETHLIB_ROOT" >&2
        exit 1
    fi
    if [ "${ETHLIB_ALLOW_COMMIT_MISMATCH:-0}" = 1 ]; then
        echo "ERROR: --full checks EthLib at its pinned commit; unset ETHLIB_ALLOW_COMMIT_MISMATCH" >&2
        exit 1
    fi
    if [ -n "${SOUNDNESS_PLANTED_REV:-}" ] &&
        [ "$(git rev-parse --verify "${SOUNDNESS_PLANTED_REV}^{commit}" 2> /dev/null)" != "$head_sha" ]; then
        echo "ERROR: --full plants into HEAD; SOUNDNESS_PLANTED_REV names another revision" >&2
        exit 1
    fi
    if [ -n "${SOUNDNESS_PLANTED_CARGO_ARGS:-}" ]; then
        echo "ERROR: --full builds with the planted profile; unset SOUNDNESS_PLANTED_CARGO_ARGS" >&2
        exit 1
    fi
fi

# Every test the soundness crate holds, and every test of the fuzz corpus
# replay, by name. A test that stops being compiled (a cfg, a moved module) or
# one added without being listed here fails its gate, so the count a run
# reports is exactly the set it is meant to be.
SOUNDNESS_TESTS="
every_covered_path_names_a_tracked_file
every_planted_patch_is_registered_and_names_its_invariant
every_planted_patch_still_applies
every_registered_test_exists_and_is_not_disabled
the_ethlib_manifest_check_refuses_a_drifted_copy
the_ethlib_manifest_matches_the_registry
the_registry_is_well_formed
tests::a_binary_inferred_from_two_files_is_refused_only_for_itself
tests::a_binary_target_the_package_does_not_have_is_refused
tests::a_binarys_modules_are_followed_from_its_root
tests::a_checkout_that_cannot_be_read_is_a_problem
tests::a_command_prefixed_with_in_keeps_its_modifiers
tests::a_commit_mismatch_is_all_the_flag_lets_pass
tests::a_declared_binary_path_is_normalized_or_refused
tests::a_declared_binary_target_resolves_to_its_path
tests::a_discovered_binary_target_has_only_its_own_sources
tests::a_doc_comment_starting_with_a_comment_refuses_the_file
tests::a_fifo_or_a_directory_is_refused_without_blocking
tests::a_forbidden_word_starts_at_an_identifier_s_first_character
tests::a_library_target_is_the_one_its_manifest_gives
tests::a_librarys_modules_are_not_the_binarys_beside_it
tests::a_macros_tokens_declare_no_module
tests::a_macros_tokens_define_no_test
tests::a_malformed_reference_is_refused_before_any_checkout_io
tests::a_malformed_test_target_is_refused
tests::a_name_glued_to_a_number_refuses_the_file
tests::a_name_literal_is_no_interpolating_prefix
tests::a_name_right_after_a_hash_refuses_the_file
tests::a_raw_module_name_keeps_its_prefix_only_in_the_module_path
tests::a_raw_name_that_is_no_keyword_loses_its_prefix_in_the_module_path_too
tests::a_reference_resolves_to_one_public_declaration_of_its_kind
tests::a_referenced_file_has_to_be_its_pinned_blob
tests::a_replaced_commit_is_read_as_itself
tests::a_symbolic_link_is_refused_even_to_identical_bytes
tests::a_test_is_found_only_in_its_own_inline_module
tests::a_test_target_selects_its_own_binary
tests::an_escaped_identifier_refuses_the_file
tests::an_exit_command_refuses_the_file
tests::an_exponent_after_a_number_s_point_refuses_the_file
tests::an_inline_modules_path_is_its_directory
tests::an_interpolating_form_after_a_number_s_point_refuses_the_file
tests::an_invariant_names_one_of_the_three_chains
tests::an_opener_glued_to_a_token_refuses_the_file
tests::autobins_false_leaves_only_the_declared_binary_targets
tests::comments_and_literals_end_where_lean_ends_them
tests::git_selection_variables_in_the_environment_are_ignored
tests::globs_stay_within_segments_unless_doubled
tests::identifier_characters_are_lean_s
tests::interpolated_strings_expose_their_code
tests::lean_comments_and_strings_hide_their_contents
tests::lean_declarations_follow_namespaces_sections_and_mutual_blocks
tests::lean_end_closes_one_scope_per_component
tests::lean_forbidden_tokens_are_whole_identifiers_outside_comments
tests::lean_visibility_follows_the_module_system
tests::modifiers_on_earlier_lines_still_apply
tests::module_declarations_are_read_from_code_only
tests::module_paths_follow_the_file_layout
tests::patch_headers_name_their_invariant_and_test
tests::steps_the_kernel_does_not_check_are_forbidden
tests::test_attributes_read_through_blank_lines_and_comments
tests::test_attributes_see_ignore_and_cfg
tests::the_lexer_counts_unsafe_tokens_only
tests::the_manifest_mirrors_the_registry_both_ways
tests::unsupported_interpolating_forms_refuse_the_file
unsafe_stays_within_the_reviewed_baseline
"
FUZZ_REPLAY_TESTS="
every_target_has_a_corpus
light_client_proofs
light_client_ranking
p2p_gossip_decode
p2p_reqresp_decode
rewards_diff
rpc_parsers
ssz_roundtrip
stf_block_fuzz
stf_forkchoice_diff
"
# How many tests scripts/test_check_ethlib_diff.py holds, for the same reason.
ETHLIB_SCRIPT_TESTS=91

# Fail unless the tests `cargo test ... -- --list` prints (its arguments) are
# exactly the names in $2. Prints how many there are.
expect_test_names() {
    local label=$1 expected=$2
    shift 2
    local listed
    listed=$("$@" -- --list < /dev/null | sed -n 's/: test$//p' | sort)
    if [ "$listed" != "$(echo "$expected" | sed '/^$/d' | sort)" ]; then
        echo "ERROR: $label does not compile exactly the tests verify.sh lists" >&2
        diff <(echo "$expected" | sed '/^$/d' | sort) <(echo "$listed") >&2 || true
        exit 1
    fi
    echo "$listed" | sed '/^$/d' | wc -l | tr -d ' '
}

passed_gates=()
skipped_gates=()
# Gates that need what this repository cannot hold (an EthLib checkout): named
# in the summary. --structural still passes without them; --full refuses to
# start without ETHLIB_ROOT and fails at the end if any is listed here.
not_run_gates=()
gate() {
    echo
    echo "=== $1 ==="
}
pass() {
    passed_gates+=("$1")
    echo "PASS: $1"
}

structural() {
    gate "make lint"
    make lint
    pass "make lint"

    gate "soundness/ fmt and clippy"
    cargo fmt --manifest-path soundness/Cargo.toml -- --check
    cargo clippy --locked --manifest-path soundness/Cargo.toml --all-targets -- -D warnings
    pass "soundness/ fmt and clippy"

    gate "soundness/ tests (drift guard, registry, unsafe baseline)"
    local log expected
    expected=$(expect_test_names "the soundness crate" "$SOUNDNESS_TESTS" \
        cargo test --locked --manifest-path soundness/Cargo.toml --profile "$SOUNDNESS_PROFILE")
    log=$(mktemp)
    if ! cargo test --locked --manifest-path soundness/Cargo.toml --profile "$SOUNDNESS_PROFILE" \
        > "$log" 2>&1 < /dev/null; then
        cat "$log"
        rm -f "$log"
        echo "ERROR: the soundness crate's tests failed" >&2
        exit 1
    fi
    cat "$log"
    local counts passed failed
    counts=$(soundness_test_counts "$log")
    rm -f "$log"
    read -r passed failed _ <<< "$counts"
    if [ "$passed" -ne "$expected" ] || [ "$failed" -ne 0 ]; then
        echo "ERROR: expected the $expected listed soundness tests to pass, saw $passed passed, $failed failed" >&2
        exit 1
    fi
    pass "soundness/ tests ($passed of $expected passed)"

    gate "Lockfile parity (root, soundness/, fuzz/)"
    python3 -B soundness/scripts/check_lock_parity.py "$root"
    pass "lockfile parity"

    gate "soundness/ feature graph keeps the decoders' nesting limits"
    local tree
    tree=$(cargo tree --locked --manifest-path soundness/Cargo.toml --all-features --target all -e features)
    if echo "$tree" | grep -E 'prost feature "no-recursion-limit"|serde_json feature "unbounded_depth"'; then
        echo "ERROR: the soundness crate lifts a decoder's nesting limit" >&2
        exit 1
    fi
    pass "soundness/ feature graph"

    gate "Roadmap registry table matches invariants.toml"
    soundness_registry "$root" check-roadmap soundness/ROADMAP.md
    pass "roadmap sync"

    gate "Changelog's S0, S1 and S2 tables match invariants.toml"
    soundness_registry "$root" check-changelog soundness/CHANGELOG.md S0 S1 S2
    pass "changelog sync"

    gate "EthLib references and vectors"
    log=$(mktemp)
    if ! python3 -B soundness/scripts/test_check_ethlib_diff.py > "$log" 2>&1 < /dev/null; then
        cat "$log"
        rm -f "$log"
        echo "ERROR: the tests of check_ethlib_diff.py failed" >&2
        exit 1
    fi
    cat "$log"
    local ran
    ran=$(sed -n 's/^Ran \([0-9]*\) tests* in .*/\1/p' "$log")
    # A line that is `OK` alone: unittest says `OK (skipped=1)` when it skipped one.
    if [ "$ran" != "$ETHLIB_SCRIPT_TESTS" ] || ! grep -qx OK "$log"; then
        rm -f "$log"
        echo "ERROR: expected the $ETHLIB_SCRIPT_TESTS tests of check_ethlib_diff.py to run and pass, none skipped; it ran $ran" >&2
        exit 1
    fi
    rm -f "$log"
    if [ -n "$ethlib_root" ]; then
        local mismatch=()
        if [ "${ETHLIB_ALLOW_COMMIT_MISMATCH:-0}" = 1 ]; then
            mismatch=(--allow-commit-mismatch)
        fi
        soundness_registry "$root" check-ethlib --ethlib-root "$ethlib_root" ${mismatch[@]+"${mismatch[@]}"}
        python3 -B soundness/scripts/check_ethlib_diff.py --ethlib-root "$ethlib_root" \
            ${mismatch[@]+"${mismatch[@]}"}
        pass "EthLib references and vectors ($ran of $ETHLIB_SCRIPT_TESTS script tests passed), against $ethlib_root"
    else
        python3 -B soundness/scripts/check_ethlib_diff.py
        echo "NOT RUN against EthLib (ETHLIB_ROOT unset): the references' declarations, the"
        echo "transliteration's fingerprints and its anchor vectors. The manifest's agreement"
        echo "with the registry was checked by the drift guard above."
        not_run_gates+=("EthLib checkout checks (ETHLIB_ROOT unset)")
        pass "EthLib vectors, offline ($ran of $ETHLIB_SCRIPT_TESTS script tests passed)"
    fi

    gate "Beacon spec-ref anchors"
    if [ "${SKIP_SPEC_REFS:-0}" = 1 ]; then
        echo "SKIPPED (SKIP_SPEC_REFS=1)"
        skipped_gates+=("spec refs")
    else
        python3 -B .github/scripts/check_specrefs.py
        pass "spec refs"
    fi
}

invariants() {
    gate "Registered invariant tests, by exact name"
    local plan work
    work=$(mktemp -d)
    plan="$work/plan.tsv"
    soundness_registry "$root" plan > "$plan"
    if [ ! -s "$plan" ]; then
        echo "ERROR: no enforced invariant names a test" >&2
        rm -rf "$work"
        exit 1
    fi
    local group=0 total=0 ok=1 last_id="" id_executed=0 id_min=0
    local id krate target min names status expected passed failed summaries
    while IFS="$(printf '\t')" read -r id krate target min names; do
        if [ "$id" != "$last_id" ]; then
            if [ -n "$last_id" ] && [ "$id_executed" -lt "$id_min" ]; then
                echo "  FAIL $last_id: executed $id_executed, min_executed $id_min"
                ok=0
            fi
            last_id=$id
            id_executed=0
            id_min=$min
        fi
        group=$((group + 1))
        local log="$work/$group.log"
        status=0
        # shellcheck disable=SC2086  # names is a space-separated list on purpose
        soundness_run_group "$root" "$log" "$krate" "$target" $names || status=$?
        # shellcheck disable=SC2086
        expected=$(soundness_count_words $names)
        read -r passed failed summaries <<< "$(soundness_test_counts "$log")"
        if [ "$status" -ne 0 ] || [ "$failed" -ne 0 ] || [ "$passed" -ne "$expected" ]; then
            echo "  FAIL $id $krate $target: exit $status, $passed passed, $failed failed, $expected named"
            tail -n 40 "$log" | sed 's/^/    /'
            ok=0
        else
            echo "  ok   $id $krate $target: $passed/$expected passed"
        fi
        id_executed=$((id_executed + passed))
        total=$((total + passed))
    done < "$plan"
    if [ -n "$last_id" ] && [ "$id_executed" -lt "$id_min" ]; then
        echo "  FAIL $last_id: executed $id_executed, min_executed $id_min"
        ok=0
    fi
    rm -rf "$work"
    if [ "$ok" -ne 1 ]; then
        echo "ERROR: a registered invariant test did not run and pass" >&2
        exit 1
    fi
    pass "invariant tests ($total passed)"

    # The registry's run above builds under the default (mainnet) preset, so
    # the update ranking test checks only the mainnet vectors there; this run
    # checks the minimal ones.
    gate "Update ranking vectors under the minimal preset"
    local ranking=beacon::light_client::tests::update_ranking_matches_the_pinned_ethlib_vectors
    local limit=() log
    if [ -n "${SOUNDNESS_TEST_TIMEOUT:-}" ] && command -v timeout > /dev/null 2>&1; then
        limit=(timeout "$SOUNDNESS_TEST_TIMEOUT")
    fi
    log=$(mktemp)
    status=0
    ${limit[@]+"${limit[@]}"} cargo test --locked --profile "$SOUNDNESS_PROFILE" \
        -p ethlambda-state-transition --lib --features preset-minimal -- --exact "$ranking" \
        > "$log" 2>&1 < /dev/null || status=$?
    read -r passed failed summaries <<< "$(soundness_test_counts "$log")"
    if [ "$status" -ne 0 ] || [ "$passed" -ne 1 ] || [ "$failed" -ne 0 ]; then
        tail -n 40 "$log" | sed 's/^/    /'
        rm -f "$log"
        echo "ERROR: $ranking under preset-minimal: exit $status, $passed passed, $failed failed" >&2
        exit 1
    fi
    rm -f "$log"
    pass "update ranking vectors under the minimal preset (1 of 1 passed)"
}

fuzz_replay() {
    gate "Fuzz corpus replay (stable toolchain)"
    local log expected
    expected=$(expect_test_names "the fuzz corpus replay" "$FUZZ_REPLAY_TESTS" \
        cargo test --locked --manifest-path fuzz/Cargo.toml --profile release-fast \
        --test corpus_replay)
    log=$(mktemp)
    if ! cargo test --locked --manifest-path fuzz/Cargo.toml --profile release-fast \
        --test corpus_replay > "$log" 2>&1 < /dev/null; then
        cat "$log"
        rm -f "$log"
        echo "ERROR: the fuzz corpus replay failed" >&2
        exit 1
    fi
    cat "$log"
    local passed failed
    read -r passed failed _ <<< "$(soundness_test_counts "$log")"
    rm -f "$log"
    if [ "$passed" -ne "$expected" ] || [ "$failed" -ne 0 ]; then
        echo "ERROR: the corpus replay passed $passed of its $expected tests, $failed failed" >&2
        exit 1
    fi
    pass "fuzz corpus replay ($passed of $expected passed)"
}

planted() {
    gate "Planted-bug kill matrix"
    soundness/planted/run.sh
    pass "planted bugs"
}

case "$mode" in
    --structural) structural ;;
    --invariants) invariants ;;
    --planted) planted ;;
    --full)
        structural
        invariants
        fuzz_replay
        planted
        ;;
esac

echo
echo "=== Summary ($mode, $head_sha) ==="
for gate_name in "${passed_gates[@]}"; do
    echo "  PASS     $gate_name"
done
if [ "${#not_run_gates[@]}" -gt 0 ]; then
    for gate_name in "${not_run_gates[@]}"; do
        echo "  NOT RUN  $gate_name"
    done
fi
# Checked up front too: a --full run is evidence for $head_sha only if the
# tree it ends on is still that commit with no change, or an edit made while
# the gates ran could have left them judging different sources.
if [ "$mode" = --full ]; then
    if [ "$(git rev-parse HEAD)" != "$head_sha" ]; then
        echo "ERROR: HEAD moved during the run" >&2
        exit 1
    fi
    changes="$(tree_changes)"
    if [ -n "$changes" ]; then
        printf '%s\n' "$changes" >&2
        echo "ERROR: the working tree changed during the run" >&2
        exit 1
    fi
fi
# Checked up front too (ETHLIB_ROOT has to be set): a --full run is evidence
# only if every gate ran, so one reported as not run fails it.
if [ "$mode" = --full ] && [ "${#not_run_gates[@]}" -gt 0 ]; then
    echo "ERROR: --full ran with ${#not_run_gates[@]} gate(s) not run" >&2
    exit 1
fi
if [ "${#skipped_gates[@]}" -gt 0 ]; then
    for gate_name in "${skipped_gates[@]}"; do
        echo "  SKIPPED  $gate_name"
    done
    echo "PARTIAL: ${#skipped_gates[@]} gate(s) skipped"
    # Checked up front too; this keeps a gate skipped some other way from
    # passing for a full run. Any other run that skipped what it may exits 0.
    if [ "$mode" = --full ]; then
        exit 1
    fi
else
    echo "All selected gates passed"
fi
