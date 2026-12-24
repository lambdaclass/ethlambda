#!/usr/bin/env bash
# Run ethlambda's soundness gates.
#
#   soundness/verify.sh [--structural | --invariants | --planted | --full]
#
# --structural   make lint (inert paths, decoder nesting limits, the four
#                clippy passes); fmt and clippy of soundness/; the soundness
#                crate's own tests (the drift guard); lockfile parity; the
#                soundness crate's feature graph; the roadmap's registry
#                table; the beacon spec-ref anchors.
# --invariants   every test the registry names for an enforced invariant, by
#                exact name: each group must run exactly the tests it names and
#                all must pass, and each invariant at least its min_executed.
# --planted      soundness/planted/run.sh: every planted patch must be killed.
# --full         (default) all of the above, plus the fuzz corpus replay.
#
# Fails at the first gate that fails. CARGO_TARGET_DIR is honoured, except by
# --planted, which builds in a target directory of its own (see
# planted/run.sh); SOUNDNESS_TEST_TIMEOUT (seconds) bounds each test run where
# `timeout` exists. SKIP_SPEC_REFS=1 skips the spec-ref gate (it downloads the
# pinned consensus-specs tarball); a skipped gate is reported as skipped.
#
# --full is the run evidence is recorded from, so it refuses anything that
# would make its result say less than it claims: a working tree with any
# change (tracked or untracked, every untracked file counted whatever
# status.showUntrackedFiles says) when it starts or when it ends, HEAD
# moving during the run, a skipped gate, or a SOUNDNESS_PLANTED_REV naming
# another revision than HEAD.
set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"
# shellcheck source=scripts/lib.sh
. soundness/scripts/lib.sh

mode=${1:---full}
case "$mode" in
    --structural | --invariants | --planted | --full) ;;
    *)
        sed -n '2,27p' "$0"
        exit 2
        ;;
esac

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
    if [ -n "${SOUNDNESS_PLANTED_REV:-}" ] &&
        [ "$(git rev-parse --verify "${SOUNDNESS_PLANTED_REV}^{commit}" 2> /dev/null)" != "$head_sha" ]; then
        echo "ERROR: --full plants into HEAD; SOUNDNESS_PLANTED_REV names another revision" >&2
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
the_registry_is_well_formed
tests::a_binary_inferred_from_two_files_is_refused_only_for_itself
tests::a_binary_target_the_package_does_not_have_is_refused
tests::a_binarys_modules_are_followed_from_its_root
tests::a_declared_binary_path_is_normalized_or_refused
tests::a_declared_binary_target_resolves_to_its_path
tests::a_discovered_binary_target_has_only_its_own_sources
tests::a_library_target_is_the_one_its_manifest_gives
tests::a_librarys_modules_are_not_the_binarys_beside_it
tests::a_macros_tokens_declare_no_module
tests::a_macros_tokens_define_no_test
tests::a_malformed_test_target_is_refused
tests::a_raw_module_name_keeps_its_prefix_only_in_the_module_path
tests::a_raw_name_that_is_no_keyword_loses_its_prefix_in_the_module_path_too
tests::a_test_is_found_only_in_its_own_inline_module
tests::a_test_target_selects_its_own_binary
tests::an_inline_modules_path_is_its_directory
tests::an_invariant_names_one_of_the_three_chains
tests::autobins_false_leaves_only_the_declared_binary_targets
tests::globs_stay_within_segments_unless_doubled
tests::module_declarations_are_read_from_code_only
tests::module_paths_follow_the_file_layout
tests::patch_headers_name_their_invariant_and_test
tests::test_attributes_read_through_blank_lines_and_comments
tests::test_attributes_see_ignore_and_cfg
tests::the_lexer_counts_unsafe_tokens_only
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
    python3 soundness/scripts/check_lock_parity.py "$root"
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

    gate "Beacon spec-ref anchors"
    if [ "${SKIP_SPEC_REFS:-0}" = 1 ]; then
        echo "SKIPPED (SKIP_SPEC_REFS=1)"
        skipped_gates+=("spec refs")
    else
        python3 .github/scripts/check_specrefs.py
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
