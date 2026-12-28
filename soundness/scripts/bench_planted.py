#!/usr/bin/env python3
"""Time soundness/planted/run.sh under several settings, on a seeded sample.

  soundness/scripts/bench_planted.py --prepare
  soundness/scripts/bench_planted.py [--seed N] [--sample N] [--repeat N]
                                     [--budget SECONDS] [--json FILE] [CONFIG...]

A CONFIG is a name in CONFIGS below (default: `before` and `after`). All of them
plant the same patches into HEAD with this checkout's run.sh, so only the
settings differ. `before` is how the runner worked at first: ThinLTO on, one
worker.

The sample is random but reproducible: each crate gives a share proportional to
its patches, and --seed decides which.
The same seed, size and HEAD always pick the same patches. Without --seed one
is drawn, printed and written to --json. Compare numbers only within one seed;
run a few seeds to see how much the choice of patches matters.

--prepare builds each config's baseline, untimed. It is slow the first time and
only rebuilds what changed after that. A timed run then stays under --budget
(default 280 s for everything it runs, so with cleanup it ends within 5
minutes): out of time, it is stopped, says how far it got and exits 1 rather
than report on part of a sample. A machine busy with other work may need a
smaller --sample, or one CONFIG per call with one --seed.

A small sample understates the workers: each one's first patch in a crate has
no incremental cache to build on, and with few patches most are first ones. To
see the rate of a long run, time one CONFIG with a --sample of 12 or more.

Columns: the run's wall time and CPU time; `setup`, up to the first patch
(baseline of the sampled invariants, clones, control baseline); and the time per
patch after that. CPU time is the one to trust when other work shares the
machine. `projected` is patch time scaled to every patch: an estimate, not a
run, and without the baselines, which do not grow with the patches. A config
that does not kill every sampled patch fails the benchmark.
"""

import argparse
import collections
import hashlib
import json
import os
import pathlib
import re
import secrets
import signal
import subprocess
import sys
import threading
import time


def git(*args, cwd=None):
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True
    ).stdout.strip()


def crate_of(patch_text):
    path = re.search(r"^diff --git a/(\S+)", patch_text, re.M)[1]
    parts = path.split("/")
    # crates/net/p2p, crates/common/types, crates/storage, bin/ethlambda, ...
    return "/".join(parts[: parts.index("src")]) if "src" in parts else parts[0]


def cargo_args(**settings):
    pairs = {"inherits": '"release-fast"', **settings}
    return " ".join(f"--config profile.planted.{k}={v}" for k, v in pairs.items())


# Settings each config runs under; empty means run.sh's own defaults. One target
# directory per set of cargo arguments, so configs that build alike share builds.
THIN = cargo_args(lto="false")
NO_THIN = cargo_args(lto='"off"')
# The defaults, but with the workspace's crates at release-fast's opt-level.
OPT_3 = cargo_args(**{"lto": '"off"', "codegen-units": 256, 'package."*".codegen-units': 16})
CONFIGS = {
    "before": {"SOUNDNESS_PLANTED_CARGO_ARGS": THIN, "SOUNDNESS_PLANTED_JOBS": "1"},
    "no-thinlto": {"SOUNDNESS_PLANTED_CARGO_ARGS": NO_THIN, "SOUNDNESS_PLANTED_JOBS": "1"},
    "one-worker": {"SOUNDNESS_PLANTED_JOBS": "1"},
    "opt-level-3": {"SOUNDNESS_PLANTED_CARGO_ARGS": OPT_3},
    "after": {},
}


def pick_sample(root, size, seed):
    # Ranked by hash rather than drawn with `random`, whose picks for a seed may
    # differ between Python versions.
    def rank(text):
        return hashlib.sha256(f"{seed}:{text}".encode()).digest()

    folder = "soundness/planted/patches"
    names = git("ls-tree", "--name-only", "HEAD", f"{folder}/", cwd=root).split()
    groups = collections.defaultdict(list)
    for name in names:
        groups[crate_of(git("show", f"HEAD:{name}", cwd=root))].append(os.path.basename(name))
    size = min(size, len(names))
    # Largest remainder: whole shares first, then what is left over to the
    # crates that rounding down cost the most. Exactly `size` patches.
    exact = {crate: size * len(patches) / len(names) for crate, patches in groups.items()}
    shares = {crate: int(share) for crate, share in exact.items()}
    left = sorted(groups, key=lambda c: (shares[c] - exact[c], rank(c)))
    for crate in left[: size - sum(shares.values())]:
        shares[crate] += 1
    sample = []
    for crate in sorted(groups):
        sample += sorted(groups[crate], key=rank)[: shares[crate]]
    return sample, len(names)


class OutOfTime(Exception):
    pass


def run_once(root, targets, config, sample, seconds):
    """Run one config on `sample` within `seconds`, or until done if None."""
    settings = CONFIGS[config]
    args = settings.get("SOUNDNESS_PLANTED_CARGO_ARGS", "default")
    target = targets / hashlib.sha256(args.encode()).hexdigest()[:12]
    target.mkdir(parents=True, exist_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("SOUNDNESS_PLANTED_")}
    env.update(settings, SOUNDNESS_PLANTED_TARGET_DIR=str(target))
    load, cpu_before = os.getloadavg()[0], os.times()
    start = time.monotonic()
    process = subprocess.Popen(
        ["soundness/planted/run.sh", *sample], cwd=root, env=env, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
    )
    timed_out = threading.Event()

    def stop():
        timed_out.set()
        # What Ctrl-C does. Once, to the whole group: bash runs its trap only
        # after the command it waits for ends, and a second signal would stop
        # the script's own cleanup of its workers, clones and worktrees.
        os.killpg(process.pid, signal.SIGINT)

    timer = threading.Timer(max(seconds, 0), stop) if seconds is not None else None
    if timer:
        timer.start()
    ready = end = killed = judged = 0
    tail = collections.deque(maxlen=60)
    for line in process.stdout:
        now = time.monotonic() - start
        tail.append(line)
        if re.match(r"(Worker \d+: )?Baseline: |=== \d+ patches", line):
            ready = now
        elif line.startswith("=== Kill matrix"):
            end = now
        elif re.match(r"  [A-Z-]+: \d+ of \d+ ran", line):
            judged += 1
        elif match := re.match(r"Killed (\d+) of", line):
            killed = int(match[1])
    code = process.wait()
    if timer:
        timer.cancel()
    if timed_out.is_set():
        raise OutOfTime(f"after {judged} of {len(sample)} patches" if ready else "in the baseline")
    if code != 0 or killed != len(sample) or not end:
        sys.exit("".join(tail) + f"\nERROR: {config} killed {killed} of {len(sample)}")
    cpu = os.times()
    return {
        "config": config,
        "wall": time.monotonic() - start,
        "cpu": cpu.children_user + cpu.children_system
        - cpu_before.children_user - cpu_before.children_system,
        "setup": ready,
        "patches": end - ready,
        "load_before": load,
    }


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("configs", nargs="*", metavar="CONFIG", help=", ".join(CONFIGS))
    parser.add_argument("--prepare", action="store_true")
    parser.add_argument("--seed", type=int)
    parser.add_argument("--sample", type=int, default=3)
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--budget", type=float, default=280)
    parser.add_argument("--targets", type=pathlib.Path)
    parser.add_argument("--json", type=pathlib.Path)
    args = parser.parse_args()
    if args.sample < 1 or args.repeat < 1:
        parser.error("--sample and --repeat must be at least 1")
    configs = args.configs or ["before", "after"]
    if unknown := set(configs) - set(CONFIGS):
        parser.error(f"unknown config {', '.join(sorted(unknown))}; known: {', '.join(CONFIGS)}")

    root = git("rev-parse", "--show-toplevel")
    head = git("rev-parse", "HEAD", cwd=root)
    targets = (args.targets or pathlib.Path(root) / "target-bench-planted").resolve()
    if args.prepare:
        # No patch at all would be refused, so each run judges one per crate
        # that has any, which builds every crate a sample can need.
        sample, _ = pick_sample(root, 10**6, 0)
        first = {}
        for name in sample:
            first.setdefault(crate_of(git("show", f"HEAD:soundness/planted/patches/{name}", cwd=root)), name)
        for config in configs:
            result = run_once(root, targets, config, list(first.values()), None)
            print(f"prepared {config} in {result['wall']:.0f}s", flush=True)
        return

    seed = secrets.randbelow(2**32) if args.seed is None else args.seed
    sample, total = pick_sample(root, args.sample, seed)
    print(f"seed {seed}, HEAD {head[:9]}, {len(sample)} of {total} patches, {os.cpu_count()} CPUs")
    for name in sample:
        print(f"  {name}")
    print(f"{'CONFIG':<12} {'LOAD':>5} {'WALL':>6} {'CPU':>7} {'SETUP':>6} {'S/PATCH':>8} {'PROJECTED':>10}",
          flush=True)
    deadline = time.monotonic() + args.budget
    results = []
    # Rounds, not one config's repeats in a row, so drift hits every config alike.
    for _ in range(args.repeat):
        for config in configs:
            try:
                result = run_once(root, targets, config, sample, deadline - time.monotonic())
            except OutOfTime as progress:
                sys.exit(f"ERROR: out of time in {config}, {progress} ({args.budget:.0f}s for the whole "
                         "benchmark); run --prepare first, or see --help for a busy machine")
            per_patch = result["patches"] / len(sample)
            result["projected"] = per_patch * total
            results.append(result)
            print(f"{config:<12} {result['load_before']:>5.1f} {result['wall']:>5.0f}s "
                  f"{result['cpu']:>6.0f}s {result['setup']:>5.0f}s {per_patch:>7.1f}s "
                  f"{result['projected'] / 60:>6.0f} min", flush=True)
    if args.json:
        args.json.write_text(json.dumps(
            {"seed": seed, "head": head, "sample": sample, "of": total, "runs": results},
            indent=2) + "\n")


if __name__ == "__main__":
    main()
