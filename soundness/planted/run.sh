#!/usr/bin/env bash
# Planted-bug kill matrix: every registered patch must make its expected test fail.
#
#   soundness/planted/run.sh [PATCH_FILE...]
#
# Works in a disposable `git worktree` of one revision (HEAD, or
# $SOUNDNESS_PLANTED_REV), never in the developer's tree, and removes it on
# exit. Uncommitted changes are therefore not what gets tested: commit first.
#
#   1. Baseline: every test the registry names for an enforced invariant runs
#      by exact name and passes, each group running exactly as many tests as
#      it names (so a renamed or filtered-out test cannot pass by not running),
#      and each invariant at least its `min_executed`.
#   2. For each patch (all of them, or the ones named): apply it, run the
#      named tests of the invariant it plants a bug in, and require that the
#      build succeeded, that every one of those tests ran (passed plus failed
#      equals the number named, so a test the patch makes disappear cannot
#      pass for a kill), and that the patch's `# Expect:` test is among those
#      that FAILED. Then reset the worktree, and stop the whole run if it does
#      not come back clean.
#
# Prints the kill matrix and exits non-zero unless every patch was KILLED.
# Results other than KILLED: SURVIVED (every test passed), WRONG-TEST (tests
# failed, but not the expected one), TESTS-MISSING (fewer tests ran than the
# invariant names), NO-TESTS (nothing ran), BUILD-FAILED, APPLY-FAILED,
# TIMEOUT.
#
# Builds go to a target directory of their own, never the checkout's: cargo
# keys a workspace crate by its path inside the workspace, so a mutated build
# left in the checkout's target directory would be taken as fresh there by the
# next `cargo test` while its sources are older. That directory is
# SOUNDNESS_PLANTED_TARGET_DIR, or else the checkout's target directory
# (CARGO_TARGET_DIR, or `<root>/target`) with `-planted` appended. It is kept
# between runs, so dependencies are built once.
#
# Each patch's files are touched after it is applied and again after the
# worktree is reset, a second after the previous write, so the next build
# sees them as changed even where file times have one-second resolution
# (cargo takes a source no newer than its last build as unchanged).
#
# SOUNDNESS_TEST_TIMEOUT (seconds, default 1800) bounds each cargo run where
# `timeout` exists. SOUNDNESS_LOG_DIR, when set, receives every run's log.
# The caller's GIT_DIR, GIT_WORK_TREE and the other git variables that select
# another repository, configuration or template are unset first.
set -uo pipefail

# Before any git command: an exported GIT_WORK_TREE or GIT_DIR would make
# `git rev-parse --show-toplevel` below, and the worktree made from it, another
# checkout than this one. The list is GIT_ENVIRONMENT_OVERRIDES in
# soundness/src/lib.rs and scripts/check_ethlib_diff.py.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY \
    GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_REPLACE_REF_BASE \
    GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM \
    GIT_TEMPLATE_DIR GIT_DEFAULT_HASH GIT_GLOB_PATHSPECS GIT_NOGLOB_PATHSPECS \
    GIT_ICASE_PATHSPECS GIT_LITERAL_PATHSPECS

root=$(git rev-parse --show-toplevel) || exit 2
# shellcheck source=../scripts/lib.sh
. "$root/soundness/scripts/lib.sh"

rev=${SOUNDNESS_PLANTED_REV:-HEAD}
work=$(mktemp -d "${TMPDIR:-/tmp}/ethlambda-planted.XXXXXX") || exit 2
tree="$work/tree"
# Only this run's own worktree is removed: pruning every stale worktree of the
# repository is not this script's call to make.
cleanup() {
    git -C "$root" worktree remove --force "$tree" > /dev/null 2>&1
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# The absolute path $1 names once symlinks, `.` and `..` are resolved, whether
# or not it exists yet, so two spellings of one directory compare equal.
# Creates nothing.
canonical_path() {
    python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$1"
}

checkout_target=${CARGO_TARGET_DIR:-$root/target}
checkout_target=${checkout_target%/}
planted_target=${SOUNDNESS_PLANTED_TARGET_DIR:-$checkout_target-planted}
checkout_target=$(canonical_path "$checkout_target") || exit 2
planted_target=$(canonical_path "$planted_target") || exit 2
if [ "$planted_target" = "$checkout_target" ]; then
    echo "ERROR: SOUNDNESS_PLANTED_TARGET_DIR is the checkout's own target directory ($checkout_target)" >&2
    exit 2
fi
export CARGO_TARGET_DIR="$planted_target"
export SOUNDNESS_TEST_TIMEOUT="${SOUNDNESS_TEST_TIMEOUT:-1800}"

if [ "$rev" = HEAD ] && [ -n "$(git -C "$root" status --porcelain --untracked-files=no)" ]; then
    echo "note: the working tree has uncommitted changes; testing HEAD ($(git -C "$root" rev-parse --short HEAD)) without them"
fi
git -C "$root" worktree add --quiet --detach "$tree" "$rev" || exit 2
echo "Planted-bug run on $(git -C "$tree" rev-parse --short HEAD) in $tree"
echo "Target directory: $CARGO_TARGET_DIR"

plan="$work/plan.tsv"
patches="$work/patches.tsv"
if ! soundness_registry "$tree" plan > "$plan"; then
    echo "ERROR: could not read the registry's test plan" >&2
    exit 1
fi
if ! soundness_registry "$tree" patches > "$patches"; then
    echo "ERROR: could not read the planted patches" >&2
    exit 1
fi
if [ ! -s "$plan" ]; then
    echo "ERROR: no enforced invariant names a test" >&2
    exit 1
fi

keep_log() {
    if [ -n "${SOUNDNESS_LOG_DIR:-}" ]; then
        mkdir -p "$SOUNDNESS_LOG_DIR" && cp "$1" "$SOUNDNESS_LOG_DIR/$2"
    fi
}

# --- 1. Baseline -------------------------------------------------------------
echo
echo "=== Baseline: every registered test passes, by exact name ==="
baseline_ok=1
baseline_total=0
last_id=""
id_executed=0
id_min=0
check_id_floor() {
    if [ -n "$last_id" ] && [ "$id_executed" -lt "$id_min" ]; then
        echo "  FAIL $last_id: executed $id_executed, min_executed $id_min"
        baseline_ok=0
    fi
}
group=0
while IFS="$(printf '\t')" read -r id krate target min names; do
    group=$((group + 1))
    if [ "$id" != "$last_id" ]; then
        check_id_floor
        last_id=$id
        id_executed=0
        id_min=$min
    fi
    log="$work/baseline.$group.log"
    # shellcheck disable=SC2086  # names is a space-separated list on purpose
    soundness_run_group "$tree" "$log" "$krate" "$target" $names
    status=$?
    keep_log "$log" "baseline.$id.$group.log"
    # shellcheck disable=SC2086
    expected=$(soundness_count_words $names)
    read -r passed failed summaries <<EOF
$(soundness_test_counts "$log")
EOF
    if [ "$status" -ne 0 ] || [ "$failed" -ne 0 ] || [ "$passed" -ne "$expected" ]; then
        echo "  FAIL $id $krate $target: exit $status, $passed passed, $failed failed, $expected named"
        tail -n 30 "$log" | sed 's/^/    /'
        baseline_ok=0
    else
        echo "  ok   $id $krate $target: $passed/$expected passed"
    fi
    id_executed=$((id_executed + passed))
    baseline_total=$((baseline_total + passed))
done < "$plan"
check_id_floor
if [ "$baseline_ok" -ne 1 ]; then
    echo "ERROR: the baseline is not green; no patch can be judged against it" >&2
    exit 1
fi
echo "Baseline: $baseline_total registered tests passed"

# --- 2. Patches --------------------------------------------------------------
# Give every file patch $1 changes a modification time newer than any build
# that started before this call: `git apply` and `git reset` rewrite those
# files, but a rewrite in the same second as a build's start, on a filesystem
# with one-second file times, looks no newer than that build to cargo. Hence
# the wait. `-c` creates nothing, so a file the patch adds stays gone after
# the reset. Fails when the patch's file list cannot be read or a file cannot
# be touched: a build that may not see the patch, or its reset, judges nothing.
touch_patched_files() {
    local paths path
    sleep 1 || return 1
    paths=$(git -C "$tree" apply --numstat "soundness/planted/patches/$1" | cut -f 3) ||
        return 1
    while IFS= read -r path; do
        [ -n "$path" ] || continue
        touch -c -- "$tree/$path" || return 1
    done <<PATHS
$paths
PATHS
}

# Whether patch file $1 is to be run: every patch when no others are named.
wanted() {
    local file=$1
    shift
    [ "$#" -eq 0 ] && return 0
    for name in "$@"; do
        [ "$name" = "$file" ] && return 0
    done
    return 1
}

matrix="$work/matrix.tsv"
: > "$matrix"
killed=0
total=0
while IFS="$(printf '\t')" read -r file id expect; do
    wanted "$file" "$@" || continue
    total=$((total + 1))
    echo
    echo "=== $file ($id), expecting $expect to fail ==="
    result=""
    ran=0
    planned=0
    failed_total=0
    combined="$work/patch.$total.log"
    : > "$combined"
    if ! git -C "$tree" apply "soundness/planted/patches/$file" 2> "$combined"; then
        result="APPLY-FAILED"
    else
        if ! touch_patched_files "$file"; then
            echo "ERROR: could not touch the files $file changes after applying it; stopping" >&2
            exit 1
        fi
        group=0
        built=1
        timed_out=0
        while IFS="$(printf '\t')" read -r plan_id krate target min names; do
            [ "$plan_id" = "$id" ] || continue
            group=$((group + 1))
            # shellcheck disable=SC2086
            planned=$((planned + $(soundness_count_words $names)))
            log="$work/patch.$total.$group.log"
            # shellcheck disable=SC2086
            soundness_run_group "$tree" "$log" "$krate" "$target" $names
            status=$?
            cat "$log" >> "$combined"
            read -r passed failed summaries <<EOF
$(soundness_test_counts "$log")
EOF
            ran=$((ran + passed + failed))
            failed_total=$((failed_total + failed))
            if [ "$status" -eq 124 ]; then
                timed_out=1
            elif [ "$status" -ne 0 ] && [ "$summaries" -eq 0 ]; then
                built=0
            fi
        done < "$plan"
        if [ "$timed_out" -eq 1 ]; then
            result="TIMEOUT"
        elif [ "$built" -eq 0 ]; then
            result="BUILD-FAILED"
        elif [ "$ran" -eq 0 ]; then
            result="NO-TESTS"
        elif [ "$ran" -ne "$planned" ]; then
            result="TESTS-MISSING"
        elif [ "$failed_total" -eq 0 ]; then
            result="SURVIVED"
        elif grep -qF "test $expect ... FAILED" "$combined"; then
            result="KILLED"
            killed=$((killed + 1))
        else
            result="WRONG-TEST"
        fi
    fi
    keep_log "$combined" "patch.$file.log"
    echo "  $result: $ran of $planned ran, $failed_total failed"
    if [ "$result" != "KILLED" ]; then
        tail -n 40 "$combined" | sed 's/^/    /'
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$file" "$id" "$result" "$ran" "$failed_total" "$expect" >> "$matrix"
    if ! git -C "$tree" reset --quiet --hard HEAD || ! git -C "$tree" clean --quiet -fd ||
        [ -n "$(git -C "$tree" status --porcelain)" ]; then
        echo "ERROR: the disposable worktree did not reset cleanly after $file; stopping" >&2
        git -C "$tree" status --short >&2
        exit 1
    fi
    if ! touch_patched_files "$file"; then
        echo "ERROR: could not touch the files $file changes after the reset; stopping" >&2
        exit 1
    fi
done < "$patches"

echo
echo "=== Kill matrix ($(git -C "$tree" rev-parse --short HEAD)) ==="
printf '%-52s %-10s %-13s %4s %6s  %s\n' "PATCH" "INVARIANT" "RESULT" "RAN" "FAILED" "EXPECTED FAILURE"
while IFS="$(printf '\t')" read -r file id result ran failed expect; do
    printf '%-52s %-10s %-13s %4s %6s  %s\n' "$file" "$id" "$result" "$ran" "$failed" "$expect"
done < "$matrix"
echo
if [ "$total" -eq 0 ]; then
    echo "ERROR: no planted patch was run" >&2
    exit 1
fi
echo "Killed $killed of $total planted patches"
[ "$killed" -eq "$total" ]
