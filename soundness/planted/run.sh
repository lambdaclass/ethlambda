#!/usr/bin/env bash
# Planted-bug kill matrix: every registered patch must make its expected test fail.
#
#   soundness/planted/run.sh [PATCH_FILE...]
#
# Works in a disposable `git worktree` of one revision (HEAD, or
# $SOUNDNESS_PLANTED_REV), never in the developer's tree, and removes it on
# exit. Uncommitted changes are therefore not what gets tested: commit first.
#
#   1. Baseline: every test the registry names for an enforced invariant (of
#      the named patches' invariants only, when patches are named) runs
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
# Patches are shared out between SOUNDNESS_PLANTED_JOBS workers (default: a
# third of the CPUs, from 1 to 4), each with a worktree and a target directory
# of its own: a copy-on-write clone of the baseline's, made anew for each patch
# and removed on exit. So every patch is built from the baseline's builds, not
# from what the patch before it left (rustc's incremental cache aside, see
# `fresh_clone`), and no crate is rebuilt only to undo one.
# Where the filesystem cannot clone, there is one worker, in the baseline's own
# directory. With more than one, every worker first runs the whole baseline
# again, all at the same time: a test that fails merely because the machine is
# busy would otherwise pass for a kill. Together the workers use about as many
# build threads as there are CPUs.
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
# between runs. Patches are built in the clones only, so what it holds was
# built from commits this script recorded in it (`planted/sources`), and a run
# rebuilds just the crates whose files differ from any of those. Builds it has
# no such record for are deleted, never trusted. Its worktree has a fixed path,
# since some tests hold the path of their fixtures; a lock in the directory
# keeps a second run out of both. Builds use the `planted` profile defined
# below: `release-fast` without ThinLTO, and with the workspace's own crates at
# opt-level 1 and split into 256 codegen units rather than 16, so that a
# one-line patch recompiles less of its crate, and faster.
#
# cargo takes a source no newer than its last build as unchanged. Beside a
# clone, every source is given a time older than any build and a patch writes
# its files at least a second after the baseline's last one. Without clones,
# each patch's files are touched after it is applied and again after the
# worktree is reset, a second after the previous write. Both hold even where
# file times have one-second resolution.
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
tree=""
worker_pids=""
clones=""
# Every process below process $1, itself first.
process_tree() {
    local child
    echo "$1"
    for child in $(pgrep -P "$1"); do
        process_tree "$child"
    done
}
# Only this run's own worktrees are removed: pruning every stale worktree of the
# repository is not this script's call to make.
cleanup() {
    local pid extra running="" tries=0
    # Whatever still runs, workers, cargo and its compilers, would write into
    # what is deleted below. Found through their parents: `timeout` puts cargo
    # in a process group of its own, so a signal to the worker's misses it.
    for pid in $(pgrep -P $$); do
        running="$running $(process_tree "$pid")"
    done
    # shellcheck disable=SC2086  # a list of process ids
    kill -TERM $running 2> /dev/null
    for pid in $running; do
        while kill -0 "$pid" 2> /dev/null && [ "$tries" -lt 100 ]; do
            tries=$((tries + 1))
            sleep 0.1
        done
    done
    # shellcheck disable=SC2086
    kill -KILL $running 2> /dev/null
    for extra in "$tree" "$work"/tree.*; do
        [ -n "$extra" ] && [ -d "$extra" ] || continue
        git -C "$root" worktree remove --force "$extra" > /dev/null 2>&1
    done
    [ -z "$clones" ] || rm -rf "$clones"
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
# Whatever the environment or a cargo configuration file says, everything cargo
# writes has to be in the directory this script keeps track of.
export CARGO_BUILD_BUILD_DIR="$planted_target"
unset CARGO_BUILD_TARGET CARGO_BUILD_TARGET_DIR
export SOUNDNESS_TEST_TIMEOUT="${SOUNDNESS_TEST_TIMEOUT:-1800}"

# Given on the command line, not in Cargo.toml, so any SOUNDNESS_PLANTED_REV
# can be built with it. Everything not named is release-fast's: debug
# assertions, overflow checks. `package."*"` is every crate outside the
# workspace: built once, so finer units or a lower opt-level would gain them
# little.
# SOUNDNESS_PLANTED_CARGO_ARGS replaces them, for bench_planted.py. It may only
# set the `planted` profile: another profile, target or directory would put
# builds where neither the record below nor a worker's clone accounts for them.
SOUNDNESS_CARGO_ARGS=${SOUNDNESS_PLANTED_CARGO_ARGS:-'--config profile.planted.inherits="release-fast" --config profile.planted.lto="off" --config profile.planted.codegen-units=256 --config profile.planted.opt-level=1 --config profile.planted.package."*".codegen-units=16 --config profile.planted.package."*".opt-level=3'}
if ! printf '%s\n' "$SOUNDNESS_CARGO_ARGS" | awk '
    { for (i = 1; i <= NF; i++) if (n++ % 2 ? $i !~ /^profile\.planted\./ : $i != "--config") exit bad = 1 }
    END { exit bad || n % 2 }'; then
    echo "ERROR: SOUNDNESS_PLANTED_CARGO_ARGS may only hold '--config profile.planted.<key>=<value>' pairs" >&2
    exit 2
fi
SOUNDNESS_CARGO_ARGS="$SOUNDNESS_CARGO_ARGS --profile planted"

cpus=$(getconf _NPROCESSORS_ONLN 2> /dev/null) || cpus=1
jobs=${SOUNDNESS_PLANTED_JOBS:-}
if [ -z "$jobs" ]; then
    jobs=$((cpus / 3))
    [ "$jobs" -ge 1 ] || jobs=1
    [ "$jobs" -le 4 ] || jobs=4
fi
case "$jobs" in
    *[!0-9]* | 0*)
        echo "ERROR: SOUNDNESS_PLANTED_JOBS must be a positive number, not '$jobs'" >&2
        exit 2
        ;;
esac

if [ "$rev" = HEAD ] && [ -n "$(git -C "$root" status --porcelain --untracked-files=no)" ]; then
    echo "note: the working tree has uncommitted changes; testing HEAD ($(git -C "$root" rev-parse --short HEAD)) without them"
fi

# One run per target directory, and per the worktree that goes with it. The
# system drops this lock when the last process holding file 9 ends, however it
# ends: a killed run leaves none behind, and a compiler that outlives its run
# keeps the next one out. The file itself stays; deleting it would let two runs
# each lock a file of that name.
mkdir -p "$planted_target" || exit 2
exec 9>> "$planted_target/planted.lock" || exit 2
if ! python3 -c 'import fcntl; fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)' 2> /dev/null; then
    echo "ERROR: could not lock $planted_target/planted.lock: another run (process $(cat "$planted_target/planted.lock")) is using it; wait for it, or set SOUNDNESS_PLANTED_TARGET_DIR" >&2
    exit 2
fi
echo $$ > "$planted_target/planted.lock" || exit 2
# So that the files written from here on are newer than any earlier build, even
# with one-second file times.
sleep 1
fixed_tree="${TMPDIR:-/tmp}/ethlambda-planted-tree.$(printf '%s' "$planted_target" | cksum | cut -d ' ' -f 1)"
tree=$fixed_tree
if [ -d "$tree" ]; then
    git -C "$root" worktree remove --force "$tree" || exit 2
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

selected="$work/selected.tsv"
while IFS="$(printf '\t')" read -r file id expect; do
    wanted "$file" "$@" || continue
    printf '%s\t%s\t%s\n' "$file" "$id" "$expect"
done < "$patches" > "$selected"
total=$(wc -l < "$selected" | tr -d ' ')
if [ "$total" -eq 0 ]; then
    echo "ERROR: no planted patch was run" >&2
    exit 1
fi
# The baseline covers every group of the plan, or with patches named, the
# groups that judge them: the others would only prove what this run never uses.
baseline_plan=$plan
if [ "$#" -gt 0 ]; then
    baseline_plan="$work/baseline.tsv"
    awk -F '\t' 'NR == FNR { ids[$2]; next } $1 in ids' "$selected" "$plan" > "$baseline_plan"
fi

# Give every tracked file of worktree $1 a time older than any build. A fresh
# checkout is all new files, which cargo would take as all changed.
age_sources() {
    git -C "$1" ls-files -z | (cd "$1" && xargs -0 touch -h -t 200001010000)
}

# `planted/sources` holds a key for the compiler, the worktree's path (which
# builds can contain) and every setting cargo reads from the environment, then
# each commit the directory's builds may come from. With the same key, files that
# are the same in all of those commits and in this one need no rebuild. Commits
# are never dropped from it, since a test no longer registered leaves its builds
# behind. Anything else (another key, a commit git no longer has, no commit, no
# record) deletes the builds: nothing says what they were made from, and new
# file times alone would vouch only for those a finished run replaced.
sources="$planted_target/planted/sources"
head_commit=$(git -C "$tree" rev-parse HEAD) || exit 2
sources_key=$( (
    cd "$tree" && pwd && rustc -vV
    printf '%s\n' "$SOUNDNESS_CARGO_ARGS"
    env | grep -E '^(CARGO|RUST|CC|CXX|CFLAGS|CXXFLAGS)' |
        grep -vE '^(CARGO_BUILD_JOBS|RUST_LOG|RUST_BACKTRACE|RUST_LIB_BACKTRACE)=' | sort
) | cksum)
reuse_builds() {
    local commit commits=0 changed="$work/changed"
    [ -s "$sources" ] && [ "$(head -n 1 "$sources")" = "$sources_key" ] || return 1
    : > "$changed"
    while IFS= read -r commit; do
        commits=$((commits + 1))
        git -C "$tree" diff --no-renames --name-only --diff-filter=d -z \
            "$commit" "$head_commit" -- >> "$changed" 2> /dev/null || return 1
    done < <(tail -n +2 "$sources")
    [ "$commits" -gt 0 ] || return 1
    age_sources "$tree" || exit 2
    if [ -s "$changed" ]; then
        (cd "$tree" && xargs -0 touch -h < "$changed") || exit 2
    fi
}
# Recorded before building, so an interrupted build is accounted for too, and
# put in place whole.
record_sources() {
    cat > "$work/sources" && cp "$work/sources" "$sources.new" && mv "$sources.new" "$sources"
}
if reuse_builds; then
    echo "Reusing builds of $(($(wc -l < "$sources") - 1)) earlier commit(s)"
    if ! grep -qx "$head_commit" "$sources"; then
        { cat "$sources" && echo "$head_commit"; } | record_sources || exit 2
    fi
else
    # The record first: a deletion cut short leaves builds without one.
    rm -f "$sources" && rm -rf "$planted_target/planted" && mkdir "$planted_target/planted" || exit 2
    printf '%s\n%s\n' "$sources_key" "$head_commit" | record_sources || exit 2
fi

# --- 1. Baseline -------------------------------------------------------------
# Run every registered test by exact name in the worktree at $1, with log names
# starting with $2, and print a line per group. Fails unless each group ran
# exactly the tests it names, all passing, and each invariant its floor.
run_baseline() {
    local checkout=$1 label=$2
    local ok=1 total=0 group=0 last_id="" id_executed=0 id_min=0
    local id krate target min names log status expected passed failed summaries
    while IFS="$(printf '\t')" read -r id krate target min names; do
        group=$((group + 1))
        if [ "$id" != "$last_id" ]; then
            check_id_floor "$last_id" "$id_executed" "$id_min" || ok=0
            last_id=$id
            id_executed=0
            id_min=$min
        fi
        log="$work/$label.$group.log"
        # shellcheck disable=SC2086  # names is a space-separated list on purpose
        soundness_run_group "$checkout" "$log" "$krate" "$target" $names
        status=$?
        keep_log "$log" "$label.$id.$group.log"
        # shellcheck disable=SC2086
        expected=$(soundness_count_words $names)
        read -r passed failed summaries <<EOF
$(soundness_test_counts "$log")
EOF
        if [ "$status" -ne 0 ] || [ "$failed" -ne 0 ] || [ "$passed" -ne "$expected" ]; then
            echo "  FAIL $id $krate $target: exit $status, $passed passed, $failed failed, $expected named"
            tail -n 30 "$log" | sed 's/^/    /'
            ok=0
        else
            echo "  ok   $id $krate $target: $passed/$expected passed"
        fi
        id_executed=$((id_executed + passed))
        total=$((total + passed))
    done < "$baseline_plan"
    check_id_floor "$last_id" "$id_executed" "$id_min" || ok=0
    [ "$ok" -eq 1 ] || return 1
    echo "Baseline: $total registered tests passed"
}

# Fail, saying so, when invariant $1 executed $2 tests, fewer than its floor $3.
check_id_floor() {
    if [ -n "$1" ] && [ "$2" -lt "$3" ]; then
        echo "  FAIL $1: executed $2, min_executed $3"
        return 1
    fi
}

echo
echo "=== Baseline: every registered test passes, by exact name ==="
if ! run_baseline "$tree" baseline; then
    echo "ERROR: the baseline is not green; no patch can be judged against it" >&2
    exit 1
fi

# --- 2. Patches --------------------------------------------------------------
# Give every file patch $1 changes a modification time newer than any build
# that started before this call: `git apply` and `git reset` rewrite those
# files, but a rewrite in the same second as a build's start, on a filesystem
# with one-second file times, looks no newer than that build to cargo. Hence
# the wait. `-c` creates nothing, so a file the patch adds stays gone after
# the reset. Fails when the patch's file list cannot be read or a file cannot
# be touched: a build that may not see the patch, or its reset, judges nothing.
# Works in $worker_tree, like everything a worker runs. With a clone per patch
# there is nothing to do: see `fresh_clone`.
touch_patched_files() {
    local paths path
    [ -z "$worker_clone" ] || return 0
    sleep 1 || return 1
    paths=$(git -C "$worker_tree" apply --numstat "soundness/planted/patches/$1" | cut -f 3) ||
        return 1
    while IFS= read -r path; do
        [ -n "$path" ] || continue
        touch -c -- "$worker_tree/$path" || return 1
    done <<PATHS
$paths
PATHS
}

# Judge patch $2 of invariant $3, expecting test $4 to fail, in $worker_tree.
# $1 numbers it: its matrix row goes to row.$1. Prints its result. Fails, for
# the whole run to stop, when the worktree cannot be trusted any more.
run_patch() {
    local number=$1 file=$2 id=$3 expect=$4
    local result="" ran=0 planned=0 failed_total=0 combined="$work/patch.$number.log"
    local group=0 built=1 timed_out=0 log status passed failed summaries
    local plan_id krate target min names
    echo
    echo "=== $file ($id), expecting $expect to fail ==="
    : > "$combined"
    if [ -n "$worker_clone" ] && ! fresh_clone; then
        echo "ERROR: could not clone the baseline's builds for $file; stopping"
        return 1
    fi
    if ! git -C "$worker_tree" apply "soundness/planted/patches/$file" 2> "$combined"; then
        result="APPLY-FAILED"
    else
        if ! touch_patched_files "$file"; then
            echo "ERROR: could not touch the files $file changes after applying it; stopping"
            return 1
        fi
        while IFS="$(printf '\t')" read -r plan_id krate target min names; do
            [ "$plan_id" = "$id" ] || continue
            group=$((group + 1))
            # shellcheck disable=SC2086
            planned=$((planned + $(soundness_count_words $names)))
            log="$work/patch.$number.$group.log"
            # shellcheck disable=SC2086
            soundness_run_group "$worker_tree" "$log" "$krate" "$target" $names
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
        else
            result="WRONG-TEST"
        fi
    fi
    keep_log "$combined" "patch.$file.log"
    echo "  $result: $ran of $planned ran, $failed_total failed"
    if [ "$result" != "KILLED" ]; then
        tail -n 40 "$combined" | sed 's/^/    /'
    fi
    if ! git -C "$worker_tree" reset --quiet --hard HEAD ||
        ! git -C "$worker_tree" clean --quiet -fd ||
        [ -n "$(git -C "$worker_tree" status --porcelain)" ]; then
        echo "ERROR: the disposable worktree did not reset cleanly after $file; stopping"
        git -C "$worker_tree" status --short
        return 1
    fi
    if ! touch_patched_files "$file"; then
        echo "ERROR: could not touch the files $file changes after the reset; stopping"
        return 1
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$file" "$id" "$result" "$ran" "$failed_total" "$expect" \
        > "$work/row.$number"
}

# Replace all this worker has built by the baseline's builds, and make its
# sources, which are the baseline's again, older than them. The old clone is
# deleted beside the next patch: with its tens of thousands of files that takes
# seconds. Before a worker's first patch there is only its own baseline to wait
# out, for one-second file times.
#
# Only the worker's incremental cache is kept from patch to patch. rustc
# discards one made in another directory, so with the baseline's every patch
# would recompile its crate whole; and it checks what it reuses by content, as
# in any edit and rebuild.
fresh_clone() {
    local old="$worker_clone.old"
    if [ "$worker_clone_used" -eq 0 ]; then
        worker_clone_used=1
        sleep 1
        return 0
    fi
    wait
    [ ! -e "$old" ] || return 1
    mv "$worker_clone" "$old" && mkdir "$worker_clone" || return 1
    clone_dir "$planted_target/planted" "$worker_clone/planted" || return 1
    if [ -d "$old/planted/incremental" ]; then
        mv "$worker_clone/planted/incremental" "$old/unused" &&
            mv "$old/planted/incremental" "$worker_clone/planted/incremental" || return 1
    fi
    rm -rf "$old" &
    age_sources "$worker_tree"
}

# Worker $1, in $worker_tree with $CARGO_TARGET_DIR: with several workers, the
# baseline under load, then every patch no other worker has claimed (`mkdir`
# fails for all but one). Output is printed a patch at a time, so workers do
# not interleave. A failure leaves $work/stop, at which the others stop too.
run_worker() {
    local worker=$1 number=0 file id expect out="$work/worker.$1.out" waited
    if [ "$jobs" -gt 1 ]; then
        if ! run_baseline "$worker_tree" "worker$worker" > "$out" 2>&1; then
            cat "$out"
            echo "ERROR: the baseline is not green in worker $worker with $jobs workers running" >&2
            : > "$work/stop"
            return 1
        fi
        echo "Worker $worker: $(tail -n 1 "$out")"
        # No patch starts before every worker is green, so that all of them
        # ran their baseline beside the others.
        : > "$work/ready.$worker"
        waited=1
        while [ "$waited" -le "$jobs" ]; do
            [ ! -e "$work/stop" ] || return 1
            if [ -e "$work/ready.$waited" ]; then waited=$((waited + 1)); else sleep 1; fi
        done
    fi
    while IFS="$(printf '\t')" read -r file id expect; do
        number=$((number + 1))
        [ ! -e "$work/stop" ] || return 1
        mkdir "$work/claim.$number" 2> /dev/null || continue
        if ! run_patch "$number" "$file" "$id" "$expect" > "$out" 2>&1; then
            cat "$out" >&2
            : > "$work/stop"
            return 1
        fi
        cat "$out"
    done < "$selected"
    # The last old clone is still being deleted.
    wait
}

# Copy directory $1 to $2 sharing its blocks, or fail: a full copy per patch
# would cost gigabytes. APFS clones a whole directory in one call, which takes
# half a second where `cp -c`, going file by file, takes over ten.
clone_dir() {
    python3 - "$1" "$2" 2> /dev/null <<'PYTHON' && return 0
import ctypes, os, sys
clonefile = ctypes.CDLL(None).clonefile
sys.exit(clonefile(os.fsencode(sys.argv[1]), os.fsencode(sys.argv[2]), 0) != 0)
PYTHON
    rm -rf "$2"
    cp -Rpc "$1" "$2" 2> /dev/null && return 0
    rm -rf "$2"
    cp -Rp --reflink=always "$1" "$2" 2> /dev/null && return 0
    rm -rf "$2"
    return 1
}

[ "$jobs" -le "$total" ] || jobs=$total

# Clones sit beside the target directory: only one filesystem can share blocks.
# Only the profile's own directory is cloned, not what else is kept there.
clones=$(mktemp -d "$planted_target.XXXXXX") || exit 2
worker=1
while [ "$worker" -le "$jobs" ]; do
    if ! mkdir "$clones/$worker" ||
        ! clone_dir "$planted_target/planted" "$clones/$worker/planted"; then
        rm -rf "${clones:?}/$worker"
        jobs=$((worker - 1))
        break
    fi
    # The first worker takes over the baseline's own worktree: rustc discards
    # an incremental cache made in another directory, and there it can use the
    # baseline's from its first patch on.
    worker_tree="$work/tree.$worker"
    if [ "$worker" -eq 1 ]; then
        worker_tree=$tree
    elif ! git -C "$root" worktree add --quiet --detach "$worker_tree" "$head_commit"; then
        exit 2
    fi
    # Built from this very commit, so nothing needs rebuilding until a patch
    # touches it.
    age_sources "$worker_tree" || exit 2
    worker=$((worker + 1))
done
cloned=$jobs
if [ "$jobs" -eq 0 ]; then
    echo "note: $planted_target cannot be cloned copy-on-write; using one worker"
    jobs=1
    # Patched builds are about to go in it, so no later run may reuse it.
    rm -f "$sources" || exit 2
fi
echo
echo "=== $total patches, $jobs worker(s) ==="
if [ "$jobs" -gt 1 ]; then
    export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-$((cpus / jobs + 1))}"
fi

# So that no patch is applied within the second the last build started in.
sleep 1

worker=1
while [ "$worker" -le "$jobs" ]; do
    (
        worker_tree=$tree
        worker_clone=""
        worker_clone_used=0
        [ "$worker" -eq 1 ] || worker_tree="$work/tree.$worker"
        if [ "$worker" -le "$cloned" ]; then
            worker_clone="$clones/$worker"
            export CARGO_TARGET_DIR="$worker_clone"
            export CARGO_BUILD_BUILD_DIR="$worker_clone"
        fi
        run_worker "$worker"
    ) < /dev/null &
    worker_pids="$worker_pids $!"
    worker=$((worker + 1))
done
workers_ok=1
for pid in $worker_pids; do
    wait "$pid" || workers_ok=0
done
worker_pids=""
if [ "$workers_ok" -ne 1 ]; then
    echo "ERROR: a worker stopped; the matrix is incomplete" >&2
    exit 1
fi

matrix="$work/matrix.tsv"
number=1
while [ "$number" -le "$total" ]; do
    if ! cat "$work/row.$number"; then
        echo "ERROR: patch $number of $total has no result" >&2
        exit 1
    fi
    number=$((number + 1))
done > "$matrix"
killed=$(cut -f 3 "$matrix" | grep -cx KILLED)

echo
echo "=== Kill matrix ($(git -C "$tree" rev-parse --short HEAD)) ==="
printf '%-52s %-10s %-13s %4s %6s  %s\n' "PATCH" "INVARIANT" "RESULT" "RAN" "FAILED" "EXPECTED FAILURE"
while IFS="$(printf '\t')" read -r file id result ran failed expect; do
    printf '%-52s %-10s %-13s %4s %6s  %s\n' "$file" "$id" "$result" "$ran" "$failed" "$expect"
done < "$matrix"
echo
echo "Killed $killed of $total planted patches"
[ "$killed" -eq "$total" ]
