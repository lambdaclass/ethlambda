# Releasing ethlambda

This document describes how we publish and distribute ethlambda: Docker images on
GitHub Container Registry (`ghcr.io/lambdaclass/ethlambda`), binaries attached
to [GitHub Releases](https://github.com/lambdaclass/ethlambda/releases), and
Homebrew formulas in [lambdaclass/homebrew-tap](https://github.com/lambdaclass/homebrew-tap).
Every one of them comes in two builds: the default one embeds
[ethrex](https://github.com/lambdaclass/ethrex) as the beacon node's execution
client, and a `-minimal` one does not.

A release is cut as a **release candidate** (`vX.Y.Z-rc.N`), tested, and then
**promoted** to the final version (`vX.Y.Z`). Promotion re-publishes the tested
candidate's images rather than rebuilding them, so what ships is what was tested.

Three workflows do the publishing, and two more check what they publish:

| Workflow | Trigger | Publishes |
|----------|---------|-----------|
| [Release](.github/workflows/release.yaml) | push to `main` | `unstable`, `sha-<7>` (and `-minimal` and `-shadow` twins). It also builds the binaries and the changelog, publishing neither, so a broken release path shows up on main rather than on the next tag. Runs on `main` wait for each other rather than cancel each other, so a newer push never cuts off a run in progress before it publishes every variant and its `sha-<7>`. `unstable` only moves forward, and its `-minimal` and `-shadow` twins move together with it: a run moves all three only when none of the published `unstable` images was built from a commit newer than its own (each image's `org.opencontainers.image.revision` label). When one was, as for a re-run of an older run, no `unstable` tag moves and the run publishes only its `sha-<7>` tags, so `unstable` never moves back; if the `unstable` images are on different commits (a run failed partway through publishing them), it also warns, and re-running the newest of those commits' Release run moves them all onto it. A run a later push overtook still moves them, since that push's run may fail or never run. A commit whose run was still waiting when a newer push landed is replaced by that push's run and gets no `sha-<7>` |
| | push of a `vX.Y.Z-rc.N` tag | `X.Y.Z-rc.N` and `X.Y.Z-rc.N-minimal` images, binaries, GitHub pre-release |
| | manual run, given a `vX.Y.Z-rc.N` tag | nothing: a dry run of pushing that tag on the chosen ref. It shows the pre-release it would create and keeps its assets as a workflow artifact |
| [Release promotion](.github/workflows/release_promote.yaml) | a pre-release edited into a final release, or manual run | `X.Y.Z`, `latest` (and `-minimal` twins) |
| [Publish Docker Image](.github/workflows/docker_publish.yaml) | manual run | devnet and other ad-hoc tags, plus `sha-<7>` (and `-minimal` and `-shadow` twins) |
| [Release promotion smoke test](.github/workflows/pr_release_promotion_smoke.yaml) | pull request changing the image's build inputs, the release workflows or `Dockerfile.promote`, or manual run | nothing: checks Release and Release promotion still build and promote the way it reproduces, builds a throwaway `rc.smoke` minimal image, promotes it with the `Dockerfile.promote` Release promotion builds, and checks `--version` turns `-rc.smoke-` into `-stable-` on the same binary and that the image takes no `--ethrex.*` flags |
| [Docker Security](.github/workflows/docker_security.yml) | pull request changing the `Dockerfile` or `build.rs`, weekly, or manual run | nothing: scans an image's OS packages for CVEs (a pull request's own minimal build, otherwise a published tag, `unstable` by default) and fails on a fixable CRITICAL one. Weekly, or on demand, it also checks that two clean builds produce the same binary |

## Docker image tags

| Tag | Moves? | Source |
|-----|--------|--------|
| `latest` | yes | the latest promoted release |
| `X.Y.Z` | no | a promoted release |
| `X.Y.Z-rc.N` | no | a release candidate |
| `unstable` | yes | the newest successfully published commit from `main` |
| `sha-<7chars>` | no | a specific commit (e.g. `sha-12f8377`) |
| `devnetX` | yes | the latest image built with `devnetX` support, published by hand |

Images are multi-arch (`amd64` and `arm64`), so `docker pull` fetches the right
one for your machine.

Every tag comes in two builds, as the release binaries do. The tag itself
embeds [ethrex](https://github.com/lambdaclass/ethrex) as the beacon node's
execution client (`include-ethrex`, see [`docs/ethrex.md`](docs/ethrex.md)):
`ethlambda beacon` without `--execution-endpoint` starts it. The same tag with a
`-minimal` suffix (e.g. `latest-minimal`) is the build without ethrex. Images up
to v1.0.0 have no `-minimal` twin and were all the build without ethrex. Images
from `main` and from the manual workflow also come as a Shadow-simulator build,
tagged with a `-shadow` suffix (e.g. `unstable-shadow`). Release images do not.

```bash
docker pull ghcr.io/lambdaclass/ethlambda:latest          # latest release, ethrex embedded
docker pull ghcr.io/lambdaclass/ethlambda:latest-minimal  # latest release, without ethrex
docker pull ghcr.io/lambdaclass/ethlambda:unstable        # latest from main
docker pull ghcr.io/lambdaclass/ethlambda:devnet5         # devnet5-compatible
docker pull ghcr.io/lambdaclass/ethlambda:sha-12f8377     # pinned to a specific commit
```

## Release binaries

Every release candidate attaches two builds for each platform, plus a
`SHA256SUMS` file covering all of them. `ethlambda-<platform>` is built with
the `include-ethrex` feature: `ethlambda beacon` without `--execution-endpoint`
runs [ethrex](https://github.com/lambdaclass/ethrex) in its own process as its
execution client (see [`docs/ethrex.md`](docs/ethrex.md)).
`ethlambda-minimal-<platform>` is built without it. Both take
`--execution-endpoint`, so either runs beside an external execution client.
Up to v1.0.0, `ethlambda-<platform>` was the build without ethrex.

| Platform | ethlambda (ethrex embedded) | ethlambda-minimal |
|----------|-----------------------------|-------------------|
| Linux x86_64, glibc 2.35+ (built on Ubuntu 22.04). Targets x86-64-v3, so it needs AVX2 (Haswell or later) | `ethlambda-linux-x86_64` | `ethlambda-minimal-linux-x86_64` |
| Linux aarch64, glibc 2.35+ | `ethlambda-linux-aarch64` | `ethlambda-minimal-linux-aarch64` |
| macOS on Apple silicon | `ethlambda-macos-aarch64` | `ethlambda-minimal-macos-aarch64` |

The Docker images come in the same two builds: see
[Docker image tags](#docker-image-tags).

## Verifying a release

The binaries and the images carry GitHub build provenance attestations
(Sigstore), which tie each one to the workflow run and commit that built it.
They need no key: each run signs with a short-lived certificate bound to its
workflow identity. Final images are re-stamped at promotion, so they are attested
by the promotion run.

```bash
gh attestation verify ethlambda-linux-x86_64 --repo lambdaclass/ethlambda
gh attestation verify oci://ghcr.io/lambdaclass/ethlambda:X.Y.Z --repo lambdaclass/ethlambda
```

## Version string

`ethlambda --version` reports a channel between the version and the commit:

```
ethlambda/v0.2.0-rc.1-<sha>/x86_64-unknown-linux-gnu/rustc-v1.97.1    # candidate
ethlambda/v0.2.0-stable-<sha>/x86_64-unknown-linux-gnu/rustc-v1.97.1  # promoted image
ethlambda/v0.2.0-main-<sha>/x86_64-unknown-linux-gnu/rustc-v1.97.1    # built from main
```

The channel is baked in at build time (the git branch, or the `rc.N` suffix of a
candidate tag), and the `ETHLAMBDA_CHANNEL` environment variable overrides it at
runtime. Promotion sets `ETHLAMBDA_CHANNEL=stable` on the image config, which is
how the promoted image reports `stable` while running the candidate's binary.
The release binaries are the candidate's, so they keep reporting `rc.N`.

## Cutting a release

### 1. Create the release branch

First check that `main` pins ethrex to a release tag. Every ethrex crate in the
build must come from a `tag` of `lambdaclass/ethrex`: not a `rev`, a `branch`,
a fork or a local path, whether a manifest names it or a `[patch]` (in
`Cargo.toml` or `.cargo/config.toml`) replaces it. A release must not ship a
development commit of the execution client it embeds. The check reads what
Cargo resolved, not what the manifests say, so it runs on a checkout of
`origin/main` (it needs `jq`):

```bash
git fetch origin
git switch --detach origin/main
cargo metadata --locked --format-version 1 --features ethlambda/include-ethrex \
  | jq -r '.packages[] | select(.name == "ethrex" or (.name | startswith("ethrex-"))) | "\(.name): \(.source // "path")"' \
  | grep -v -E ': git\+https://github\.com/lambdaclass/ethrex(\.git)?\?tag='   # must print nothing
```

It lists every `ethrex` and `ethrex-*` crate in the build, the ones
`Cargo.toml` pins and the ones they pull in, each with the source Cargo
resolved it from (`path` for a local path), and drops those on an ethrex
release tag. An error from `cargo metadata` (an out-of-date lockfile, say) is
not a pass: the check did not run.

If it prints anything, move the pin to an ethrex release tag in a PR to `main`
first (the comment above the pin in `Cargo.toml` says what moving it involves),
and cut the branch once it has merged. This applies to ethrex only: `leanvm`
and the `libssz` crates are pinned by `rev` on purpose (see their comments in
`Cargo.toml`). Then cut the branch:

```bash
git switch -c release/vX.Y.Z origin/main
```

### 2. Bump the version

Set `version` under `[workspace.package]` in the root `Cargo.toml` to `X.Y.Z`.
Every workspace crate inherits it, so this is the only place to change. Then
refresh the lockfiles and check them:

```bash
make update-cargo-lock   # Cargo.lock, fuzz/Cargo.lock, tooling/event-monitor/Cargo.lock, tooling/heap-profile/Cargo.lock and tooling/rpc_bench/Cargo.lock
make check-cargo-lock    # must pass; CI's Lint job runs the same check
```

`make update-cargo-lock` updates the five lockfiles in place and upgrades no
dependency. The diff should only touch `ethlambda-*` entries, in `Cargo.lock`
and `fuzz/Cargo.lock`. `tooling/event-monitor`, `tooling/heap-profile` and
`tooling/rpc_bench` depend on no workspace crate and set their own versions, so
their lockfiles do not change. Revert anything else, and leave dependency
updates to `make update`, which keeps to the publish-age cooldown.

Then confirm nothing still carries the version you are bumping from. That is
the version `Cargo.toml` declared before your edit, which is not always the
previous release's: `main` only gets a release's bump when step 7 merges it
back. Before committing the bump, read it from `HEAD`:

```bash
PREV=$(git show HEAD:Cargo.toml | sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\(.*\)"/\1/p')
echo "bumping from $PREV"   # must name a version
git grep -n "^version = \"$PREV\"" -- '*Cargo.toml'                                            # must print nothing
git grep -n -A1 -E '^name = "ethlambda(-[a-z0-9-]+)?"$' -- '*Cargo.lock' | grep -F "\"$PREV\""   # must print nothing
```

The first catches a manifest that sets its own version rather than inheriting
the workspace's, the second a lockfile left behind. The `^version` anchor keeps
a dependency that happens to be at `$PREV` (`snap = "1.1.1"`, say) from
matching.

Commit and push the branch. The Release workflow refuses a tag whose `X.Y.Z`
differs from this version, since the binary reports the Cargo version, not the
tag.

> [!TIP]
> Dry-run the tag before pushing it: **Actions → Release → Run workflow** on
> `release/vX.Y.Z`, with `rc_tag` set to `vX.Y.Z-rc.1`. It runs everything a push
> of that tag would, including the version check, and publishes nothing. The run
> summary shows the pre-release it would create, and the assets are kept as the
> `dry-run-release-assets` artifact.

### 3. Tag a release candidate

```bash
git tag vX.Y.Z-rc.1
git push origin vX.Y.Z-rc.1
```

The Release workflow then:

1. Builds the `amd64` and `arm64` images, publishes them as `X.Y.Z-rc.1`, and
   attests the image.
2. Builds the binaries listed above and attests them.
3. Creates a GitHub pre-release named after the tag, with the binaries and
   `SHA256SUMS` attached. Its generated notes hold a Release Candidate banner, a
   paragraph on the two builds, the `docker pull` commands, a table with direct
   links to every binary and the image tags, collapsed verification steps, a
   collapsed changelog, and a link to the full comparison.

The changelog lists the [Conventional Commits](https://www.conventionalcommits.org/)
of type `feat`, `fix`, `perf`, `refactor` and `revert` since the previous final
release (never since a previous candidate). A PR title becomes its squashed
commit's subject, so a PR whose title does not follow that format is left out.
The first release has no changelog, as there is nothing to compare against: its
notes link the commits that lead to the tag instead.

### 4. Test the candidate

#### Testing checklist

Before promoting, run through the following checks on the candidate's artifacts:

- [ ] Verify `--version` on the candidate: `docker run --rm ghcr.io/lambdaclass/ethlambda:X.Y.Z-rc.N --version`
  reports `vX.Y.Z-rc.N`. If the release changes what is stored on disk, also
  verify the candidate starts cleanly over an existing data directory.
- [ ] Upgrade `ethrex-ethdocker-mainnet`
- [ ] Launch multisync on `ethrex-multisync-main`
- [ ] If a devnet is active for the release, verify the candidate keeps syncing
  and finalizing alongside the other clients on it.

Both hosts are shared with ethrex's
[release process](https://github.com/lambdaclass/ethrex/blob/main/docs/developers/release-process.md):
each always runs ethrex and ethlambda, each at its latest released version or
its active release candidate. Testing an ethlambda candidate moves ethlambda to
it; ethrex stays on its own latest release or active candidate.

If a fix is needed, commit it to `release/vX.Y.Z`, push, and tag the next
candidate (`vX.Y.Z-rc.2`). The final tag must point at the commit that was tested.

The commands for each host follow. Replace `X.Y.Z-rc.N` with the candidate under
test.

#### `ethrex-ethdocker-mainnet`

ethrex is the execution client and ethlambda the consensus client, through
eth-docker's own `ethlambda-cl-only.yml` (`CORE_FILES=ethrex.yml:ethlambda-cl-only.yml`
in `.env`). `ETHREX_SRC_BUILD_TARGET` stays on the latest ethrex release tag (or
ethrex's active release candidate, when both releases are in flight); only
`ETHLAMBDA_DOCKER_TAG` moves, to `X.Y.Z-rc.N`. It is a
`ghcr.io/lambdaclass/ethlambda` image tag, so it has no leading `v`.

```bash
ssh admin@ethrex-ethdocker-mainnet
cd eth-docker/
# In .env, set:
#   ETHLAMBDA_DOCKER_TAG=X.Y.Z-rc.N
#   ETHREX_SRC_BUILD_TARGET=<latest ethrex release tag or active RC>
nano .env
./ethd update
./ethd up
```

#### `ethrex-multisync-main`

Runs ethrex and ethlambda on `hoodi`, `sepolia` and `mainnet` through ethrex's
`tooling/sync/docker-compose.multisync.yaml`, each at its latest released version
or its active release candidate. `MULTISYNC_BRANCH` picks the ethrex side (the
latest ethrex release tag, or `release/vA.B.C` while an ethrex release is in
flight) and `ETHLAMBDA_IMAGE` the ethlambda side.

```bash
ssh admin@ethrex-multisync-main
cd ethrex/tooling/sync/
tmux kill-session -t sync 2>/dev/null || true   # drop a leftover sync session from a previous RC
tmux new-session -d -s sync "make multisync-loop-auto MULTISYNC_BRANCH=<ethrex-release-tag-or-branch> ETHLAMBDA_IMAGE=ghcr.io/lambdaclass/ethlambda:X.Y.Z-rc.N 2>&1"
```

Check progress later with `tmux attach -t sync` (detach with `Ctrl-b` then `d`),
and confirm the consensus containers run the candidate with
`docker ps --format '{{.Names}} {{.Image}}'`.

### 5. Promote the candidate

Go to the [releases page](https://github.com/lambdaclass/ethlambda/releases),
click **Edit** on the tested pre-release, and in **one** edit:

1. Change the tag to `vX.Y.Z`, choosing **Create new tag on publish**, and set its
   **Target** to `release/vX.Y.Z` (not `main`).
2. Change the title to `ethlambda vX.Y.Z`.
3. Turn the generated notes into the final ones (see
   [Release notes](#release-notes)).
4. Untick **Set as a pre-release** and tick **Set as the latest release**.
5. Click **Update release**.

> [!IMPORTANT]
> The tag rename and the pre-release untick must be saved **in the same edit**.
> The promotion fires on the edit that carries both; split across two saves,
> neither edit does, and `latest` does not move. The `Assert release was
> promoted to latest` job then fails; see [Troubleshooting](#troubleshooting).

The tag only exists once the release is saved. Check it landed on the tested
commit; the two SHAs must be identical:

```bash
git ls-remote origin refs/tags/vX.Y.Z refs/tags/vX.Y.Z-rc.N
```

If they differ, move the final tag onto the candidate's commit:
`git tag -f vX.Y.Z <rc-commit> && git push origin vX.Y.Z --force`.

The Release promotion workflow then publishes `X.Y.Z` and `latest` from the
candidate's images, and `X.Y.Z-minimal` and `latest-minimal` from its
`-minimal` ones, and attests them. For each of the two it checks that `latest`
resolves to `X.Y.Z`, that the promoted image reports `vX.Y.Z-stable`, and that
its attestation verifies.

#### Release notes

The pre-release notes are generated by CI. Turn them into the final notes in two
passes, and save them in the same **Update release** edit that renames the tag:
the assets move to the new tag's URLs at that moment, and links to the old tag
return 404.

**Update the generated text**

- Remove the opening `[!NOTE]` banner that marks the release as a Release
  Candidate.
- Replace every `X.Y.Z-rc.N` with `X.Y.Z`. This covers the Docker image tags, the
  download links, the attestation commands and the comparison link.
- Keep the paragraph on the two builds, `## Quick Upgrade`,
  `## Binaries, Images & Verification` and the collapsed `## Full Changelog` as
  generated.

**Add the curated sections**

The changelog lists commits, but it doesn't tell operators what matters in this
release. Add these sections above `## Quick Upgrade`, in this order. The executive
summary opens the notes, and the paragraph on the two builds follows it:

| Section | Content |
| --- | --- |
| Executive summary (one paragraph, no heading) | The headline change, and whether a resync or migration is required. |
| `## Upgrade Priority` | A table with the priority for each deployment (beacon node, validator client) and network, and the reason. Critical security or correctness fixes set the highest priority. |
| `## Before You Upgrade` | What the operator must know or do first, as alerts: migration or resync impact, rollback behavior (database and slashing protection) and breaking changes. |
| `## Highlights` | The improvements users will notice, with measured numbers. |
| `## What Changed` | User-facing behavior, grouped by domain: Beacon Chain, Validator Client, Engine API, Beacon API, P2P & Networking, Embedded ethrex, Security & Soundness, CLI & Metrics. Drop the domains with no changes. |
| `## Ecosystem Compatibility & Known Limitations` | Execution clients, validator clients and distributed validator (DVT) middleware tested, and known issues with their workarounds. |

In `## Before You Upgrade`, use [GitHub alerts](https://docs.github.com/en/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/basic-writing-and-formatting-syntax#alerts):

- `> [!WARNING]` when the upgrade can't be cleanly undone or carries a breaking
  change: a new `DB_VERSION` (existing data directories are refused, so the node
  resyncs from a checkpoint), a schema migration of the embedded ethrex database
  you can't roll back from, a change to the slashing-protection record, removed
  or renamed CLI flags, changed defaults, breaking API changes, a new devnet, or
  new minimum requirements (disk, CPU, execution-client version). State what
  changes and what the operator must do.
- `> [!IMPORTANT]` for what the operator needs to plan the upgrade: the measured
  duration, downtime and disk use of a migration or resync, and whether rolling
  back to the previous version works. A validator client must keep its current
  `slashing_protection.json` when it rolls back: restoring an older copy can lead
  to a slashable signature.

Drop an alert that doesn't apply. If there is no migration, resync or breaking
change, say so in one line, along with the rollback behavior. Keep the space after
`>` (`> [!WARNING]`, not `>[!WARNING]`) and leave a blank line between alerts so
each renders separately.

Take every number from a measurement of this release, and state the network and
hardware it was measured on. List only the clients this release was tested with.

```markdown
<Headline change in one or two sentences.> <Whether a resync or migration is required.>

<!-- generated: the paragraph on the two builds -->

## Upgrade Priority

| Deployment | Network | Priority | Reason |
| --- | --- | --- | --- |
| Beacon node | Mainnet | <priority> | <reason> |
| Beacon node | Testnets | <priority> | <reason> |
| Validator client | All | <priority> | <reason> |

## Before You Upgrade

> [!WARNING]
> **<Breaking change>**: <what changes>. <What the operator must do.>

> [!IMPORTANT]
> - **Migration or resync**: <what runs, and when>. It took <duration> and <disk> on <network and hardware>.
> - **Rollback**: <whether the previous version can open the data directory and the slashing-protection record, and how to go back>.

## Highlights

- **<Improvement>**: <before> to <after> on <network and hardware>.

## What Changed

### <Domain>

- <User-facing behavior that changed.>

## Ecosystem Compatibility & Known Limitations

- **Execution clients**: <clients and versions tested, e.g. ethrex, Geth, Nethermind, Besu, Reth, Erigon>.
- **Validator clients and DVT**: <clients and versions tested, e.g. ethlambda, Lighthouse, Prysm, Teku, Nimbus, Lodestar, Vero>.
- **Known limitations**: <issue and workaround>.

<!-- generated: Quick Upgrade, Binaries, Images & Verification, Full Changelog -->
```

### 6. Update the Homebrew formulas

[lambdaclass/homebrew-tap](https://github.com/lambdaclass/homebrew-tap) has two
formulas, one per build, both from the final tag's source tarball:

| Formula | Builds | Apple silicon bottle from |
|---------|--------|---------------------------|
| `ethlambda` | `cargo rustc --release --locked --package ethlambda --bin ethlambda --features include-ethrex` (ethrex embedded) | `ethlambda-macos-aarch64` |
| `ethlambda-minimal` | `cargo install`, no features | `ethlambda-minimal-macos-aarch64` |

The `ethlambda` formula does not use `cargo install`. With `include-ethrex`,
`cargo install --locked` cannot resolve v2.0.0's dependencies: it resolves them
twice in one process, and on the second pass cargo reads two ethrex crates
(`ethrex-repl`, `ethrex-monitor`) at the version of ethrex's nested `tooling`
workspace, not the one `Cargo.lock` names. `cargo rustc` resolves once, as the
`cargo build` the release workflow runs does, and is not affected.
lambdaclass/ethrex#7741 fixes the layout in ethrex; once the ethrex this
repository pins carries it, the formula can go back to `cargo install`.

Apple silicon installs the bottle, repackaged from the release binary, so it
gets the same binary the release ships; every other platform builds from source.
A formula's source build and its bottle must be the same build, so the
`ethlambda` formula's feature flag and its bottle's asset go together. Both
formulas install a binary named `ethlambda`, so each declares `conflicts_with`
the other. Up to v1.0.0 the tap had only `ethlambda`, built without ethrex. Both
bottles are attached to one tap release tagged `ethlambda-vX.Y.Z`, because the
tap's bare `vX.Y.Z` tags are ethrex's.

Set the released version once; the commands below are then copy/paste:

```bash
export V=X.Y.Z   # no `v` prefix
```

1. Hash the source tarball, which both formulas build from. GitHub generates it
   from the final tag, so the tag must be on the tested commit (step 5) before
   this hash is taken:

   ```bash
   gh release download "v$V" -R lambdaclass/ethlambda --archive=tar.gz
   shasum -a 256 "ethlambda-$V.tar.gz"
   ```

2. Build both bottles from the release binaries and hash them. A bottle's root
   is a directory named after its formula, laid out as
   `<formula>/<version>/bin/ethlambda`:

   ```bash
   gh release download "v$V" -R lambdaclass/ethlambda \
     -p ethlambda-macos-aarch64 -p ethlambda-minimal-macos-aarch64 -p SHA256SUMS
   shasum -a 256 -c --ignore-missing SHA256SUMS
   for formula in ethlambda ethlambda-minimal; do
     chmod +x "$formula-macos-aarch64"
     mkdir -p "$formula/$V/bin"
     mv "$formula-macos-aarch64" "$formula/$V/bin/ethlambda"
     # Keep macOS extended attributes (quarantine, provenance) out of the archive.
     tar --no-xattrs --no-mac-metadata -czf "$formula-$V.arm64_sonoma.bottle.tar.gz" "$formula"
     shasum -a 256 "$formula-$V.arm64_sonoma.bottle.tar.gz"
   done
   ```

3. Create the tap release with both bottles attached. It must exist before the
   formula PR is opened, since the tap's CI installs from it. `--latest=false`
   leaves the tap's latest release on ethrex's:

   ```bash
   gh release create "ethlambda-v$V" -R lambdaclass/homebrew-tap --latest=false \
     --title "ethlambda v$V" --notes "ethlambda v$V bottles (arm64_sonoma): ethlambda and ethlambda-minimal." \
     "ethlambda-$V.arm64_sonoma.bottle.tar.gz" "ethlambda-minimal-$V.arm64_sonoma.bottle.tar.gz"
   ```

4. In the tap's `Formula/ethlambda.rb` and `Formula/ethlambda-minimal.rb`,
   update the `url`, both `sha256` values (the tarball's is the same in both;
   each bottle's is its own) and the bottle's `root_url`, plus the
   `rustup toolchain install` version if `rust-toolchain.toml` changed. Open one
   PR for both: its `Formula CI` installs each formula from the bottle and from
   source on macOS Sonoma, and `brew test-bot` builds them on Linux and on Apple
   silicon macOS. test-bot skips Intel macOS, which has no `rustup` bottle, so no
   CI builds the formulas there.

### 7. Merge the release branch back into `main`

> [!IMPORTANT]
> A release is not complete until `release/vX.Y.Z` is merged back into `main`.
> Until it is:
>
> - `main` keeps the previous `[workspace.package]` version, so everything built
>   from it (`unstable`, `sha-<7>`, devnet images) reports a version older than
>   the release that already shipped.
> - Every fix committed to `release/vX.Y.Z` for a later candidate is missing
>   from `main`, so the next release can ship without it.

Open a PR from `release/vX.Y.Z` into `main` and merge it. Before merging, run
step 1's ethrex check (the `cargo metadata` pipeline, which must print
nothing) on a checkout of the release branch's head. If a candidate fix moved
the pin off a tag, move it back to an ethrex release tag first, so the merge
never brings a development `rev` from a release branch into `main`.

Merging does not change where the next release's changelog starts. `main` only
squash-merges, so the `vX.Y.Z` tag never enters its history, and the changelog
keeps counting from the commit `release/vX.Y.Z` was cut from (`git merge-base`).

## Distribution channels

Releases are published to GitHub Releases, GHCR, and the
[lambdaclass/tap](https://github.com/lambdaclass/homebrew-tap) Homebrew tap
(`brew install lambdaclass/tap/ethlambda`, or `lambdaclass/tap/ethlambda-minimal`
for the build without ethrex). Not covered yet:

- **crates.io**: not possible while the workspace depends on `leanvm` from git,
  since crates.io rejects crates with git dependencies.
- **apt**: future work. It would be fed from the promoted release's binaries,
  after the release is promoted.

## Troubleshooting

**`latest` did not move after promotion.** Usually the tag rename and the
pre-release untick were saved as two edits. Go to **Actions → Release promotion →
Run workflow** and set `rc_tag` to the tested candidate (e.g. `v0.2.0-rc.1`) and
`version` to the final version (e.g. `v0.2.0`). Its `Verify promotion` jobs
confirm the result.

**Only one of `latest` and `latest-minimal` moved.** The promotion ran, but one
of its two legs failed. Fix the cause and re-run the promotion run's failed
jobs. A candidate missing either image fails both legs before either tag moves.

**The release run failed after the tag was pushed.** Fix the cause and re-run the
failed jobs. If the pre-release already exists, `Create GitHub pre-release`
replaces its assets instead of failing. If the fix needs a code change, tag the
next candidate instead.

**The tag names the wrong version.** Delete it (`git push origin :refs/tags/vX.Y.Z-rc.N`),
fix the version on the release branch, and tag again.

## Publishing devnet images

Devnet tags (`devnetX`) and other ad-hoc tags are published by hand:

1. Make sure CI is passing on the branch you want to publish.
2. Go to **Actions → Publish Docker Image → Run workflow**.
3. Select the branch (prefer `main`) and enter the tags, comma-separated (e.g.
   `devnet5`).

The workflow builds `amd64` and `arm64` images, regular (ethrex embedded),
`-minimal` and `-shadow`, and publishes a multi-arch manifest for each tag plus
a `sha-<7chars>` one for the commit. It refuses `latest`, `unstable`, `sha-*`
and version tags, which belong to the release workflows, and any tag ending in
`-minimal` or `-shadow`, the suffixes it adds itself: enter `devnet5`, not
`devnet5-minimal`.

## Building locally

You can build a Docker image locally for testing before publishing. The Makefile
provides a shortcut:

```bash
make docker-build                              # Builds with tag "local"
make docker-build DOCKER_TAG=my-test           # Custom tag
```

The Dockerfile accepts build arguments for customizing the build:

| Argument | Default | Description |
|----------|---------|-------------|
| `BUILD_PROFILE` | `release` | Cargo build profile |
| `FEATURES` | `""` | Extra Cargo features |
| `NO_DEFAULT_FEATURES` | `""` | Set to `--no-default-features` to drop default features |
| `LOCKED` | `--locked` | Set empty to build without `--locked` |
| `SHADOW` | `""` | Set to `1` to inject the Shadow simulator's Cargo patch |
| `SOURCE_DATE_EPOCH` | `0` | Reproducible-builds timestamp exported to build scripts that embed a date (e.g. `$(git log -1 --format=%ct)`) |

Example with custom args:

```bash
docker build --build-arg BUILD_PROFILE=debug -t ethlambda:debug .
```

`GIT_COMMIT`, `GIT_BRANCH` and `VERSION` are set by CI. When building locally,
`vergen-git2` reads the branch and commit from the local Git repo at build time;
a non-empty `GIT_BRANCH` overrides the branch it reports.
