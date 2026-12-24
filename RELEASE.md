# Releasing ethlambda

This document describes how we publish and distribute ethlambda: Docker images on
GitHub Container Registry (`ghcr.io/lambdaclass/ethlambda`), binaries attached
to [GitHub Releases](https://github.com/lambdaclass/ethlambda/releases), and a
Homebrew formula in [lambdaclass/homebrew-tap](https://github.com/lambdaclass/homebrew-tap).

A release is cut as a **release candidate** (`vX.Y.Z-rc.N`), tested, and then
**promoted** to the final version (`vX.Y.Z`). Promotion re-publishes the tested
candidate's images rather than rebuilding them, so what ships is what was tested.

Three workflows do the publishing, and two more check what they publish:

| Workflow | Trigger | Publishes |
|----------|---------|-----------|
| [Release](.github/workflows/release.yaml) | push to `main` | `unstable`, `sha-<7>` (and `-shadow` twins). It also builds the binaries and the changelog, publishing neither, so a broken release path shows up on main rather than on the next tag. Runs on `main` wait for each other rather than cancel each other, so a newer push never cuts off a run in progress before it publishes every variant and its `sha-<7>`. `unstable` only moves forward, and its `-shadow` twin moves together with it: a run moves both only when none of the published `unstable` images was built from a commit newer than its own (each image's `org.opencontainers.image.revision` label). When one was, as for a re-run of an older run, no `unstable` tag moves and the run publishes only its `sha-<7>` tags, so `unstable` never moves back; if the `unstable` images are on different commits (a run failed partway through publishing them), it also warns, and re-running the newest of those commits' Release run moves them all onto it. A run a later push overtook still moves them, since that push's run may fail or never run. A commit whose run was still waiting when a newer push landed is replaced by that push's run and gets no `sha-<7>` |
| | push of a `vX.Y.Z-rc.N` tag | `X.Y.Z-rc.N` image, binaries, GitHub pre-release |
| | manual run, given a `vX.Y.Z-rc.N` tag | nothing: a dry run of pushing that tag on the chosen ref. It shows the pre-release it would create and keeps its assets as a workflow artifact |
| [Release promotion](.github/workflows/release_promote.yaml) | a pre-release edited into a final release, or manual run | `X.Y.Z`, `latest` |
| [Publish Docker Image](.github/workflows/docker_publish.yaml) | manual run | devnet and other ad-hoc tags, plus `sha-<7>` (and `-shadow` twins) |
| [Release promotion smoke test](.github/workflows/pr_release_promotion_smoke.yaml) | pull request changing the image's build inputs, the release workflows or `Dockerfile.promote`, or manual run | nothing: checks Release and Release promotion still build and promote the way it reproduces, builds a throwaway `rc.smoke` image, promotes it with the `Dockerfile.promote` Release promotion builds, and checks `--version` turns `-rc.smoke-` into `-stable-` on the same binary |
| [Docker Security](.github/workflows/docker_security.yml) | pull request changing the `Dockerfile` or `build.rs`, weekly, or manual run | nothing: scans an image's OS packages for CVEs (a pull request's own build, otherwise a published tag, `unstable` by default) and fails on a fixable CRITICAL one. Weekly, or on demand, it also checks that two clean builds produce the same binary |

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
one for your machine. Images from `main` and from the manual workflow also come
as a Shadow-simulator build, tagged with a `-shadow` suffix (e.g.
`unstable-shadow`). Release images do not.

```bash
docker pull ghcr.io/lambdaclass/ethlambda:latest        # latest release
docker pull ghcr.io/lambdaclass/ethlambda:unstable      # latest from main
docker pull ghcr.io/lambdaclass/ethlambda:devnet5       # devnet5-compatible
docker pull ghcr.io/lambdaclass/ethlambda:sha-12f8377   # pinned to a specific commit
```

## Release binaries

Every release candidate attaches these binaries, plus a `SHA256SUMS` file:

| Asset | Platform |
|-------|----------|
| `ethlambda-linux-x86_64` | Linux x86_64, glibc 2.35+ (built on Ubuntu 22.04). Targets x86-64-v3, so it needs AVX2 (Haswell or later) |
| `ethlambda-linux-aarch64` | Linux aarch64, glibc 2.35+ |
| `ethlambda-macos-aarch64` | macOS on Apple silicon |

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

```bash
git fetch origin
git switch -c release/vX.Y.Z origin/main
```

### 2. Bump the version

Set `version` under `[workspace.package]` in the root `Cargo.toml` to `X.Y.Z`.
Every workspace crate inherits it, so this is the only place to change. Then
refresh the lockfiles and check them:

```bash
make update-cargo-lock   # Cargo.lock, fuzz/Cargo.lock, tooling/event-monitor/Cargo.lock, tooling/heap-profile/Cargo.lock, tooling/live-dashboard/Cargo.lock and tooling/rpc_bench/Cargo.lock
make check-cargo-lock    # must pass; CI's Lint job runs the same check
```

`make update-cargo-lock` updates the lockfiles in place and upgrades no
dependency. The diff should only touch `ethlambda-*` entries, in `Cargo.lock`
and `fuzz/Cargo.lock`. `tooling/event-monitor`, `tooling/heap-profile`,
`tooling/live-dashboard` and `tooling/rpc_bench` depend on no workspace crate and
set their own versions, so their lockfiles do not change. Revert anything else, and leave dependency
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
   `SHA256SUMS` attached. Its generated notes hold a Release Candidate banner, the
   `docker pull` command, a table with direct
   links to every binary and the image tags, collapsed verification steps, a
   collapsed changelog, and a link to the full comparison.

As soon as the pre-release exists, edit it and add the curated sections to its
notes (see [Release notes](#release-notes)). Every candidate gets them, not only
the final release: whoever tests a candidate needs to know what changed and what
to do before upgrading. A later candidate starts from the previous one's
sections, updated for what changed since.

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
3. Turn the candidate's notes into the final ones (see
   [Final release notes](#final-release-notes)).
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
candidate's images and attests them. It checks that `latest` resolves to
`X.Y.Z`, that the promoted image reports `vX.Y.Z-stable`, and that its
attestation verifies.

#### Release notes

A release candidate and a final release carry the same notes, in the same order.
CI generates four parts of them when it creates the pre-release, and the rest is
written by hand right after that. The generated changelog lists commits, but it
doesn't tell operators what matters in this release:

| # | Section | Source | Content |
| --- | --- | --- | --- |
| | `> [!NOTE]` Release Candidate banner | generated | Release candidates only: it opens the notes, and promotion removes it. |
| 1 | Executive summary (one paragraph, no heading) | curated | The headline change, and whether a resync or migration is required. |
| 2 | `## Upgrade Priority` | curated | A table with the priority for each deployment (beacon node, validator client) and network, and the reason. Critical security or correctness fixes set the highest priority. |
| 3 | `## Before You Upgrade` | curated | What the operator must know or do first, as alerts: migration or resync impact, rollback behavior (database and slashing protection) and breaking changes. |
| 4 | `## Highlights` | curated | The improvements users will notice, with measured numbers. |
| 5 | `## Quick Upgrade` | generated | The `docker pull` command. |
| 6 | `## Binaries, Images & Verification` | generated | Direct links to every binary and image, and collapsed verification steps. |
| 7 | `## What Changed` | curated | User-facing behavior, grouped by domain: Beacon Chain, Validator Client, Engine API, Beacon API, P2P & Networking, Security & Soundness, CLI & Metrics. Drop the domains with no changes. |
| 8 | `## Ecosystem Compatibility & Known Limitations` | curated | Execution clients, validator clients and distributed validator (DVT) middleware tested, and known issues with their workarounds. |
| 9 | `## Full Changelog` | generated | The categorized commits, collapsed, and the comparison link. |

Sections 1 to 4 go between the banner and `## Quick Upgrade`, and sections 7 and
8 between `## Binaries, Images & Verification` and `## Full Changelog`. Keep the
generated sections as generated.

##### Release candidate notes

Once CI has created the pre-release `vX.Y.Z-rc.N`, edit it to add the curated
sections, leaving the tag, the title and **Set as a pre-release** as they are.
Keep the `[!NOTE]` banner as the first thing in the notes. Re-running the
workflow for the same tag refreshes the assets and leaves the notes alone.

##### Final release notes

Promotion changes the tested candidate's notes in two ways. Save both in the same
**Update release** edit that renames the tag: the assets move to the new tag's
URLs at that moment, and links to the old tag return 404.

- Remove the opening `[!NOTE]` banner.
- Replace every `X.Y.Z-rc.N` with `X.Y.Z`. This covers the Docker image tags, the
  download links, the attestation commands and the comparison link.

##### Writing the curated sections

In `## Before You Upgrade`, use [GitHub alerts](https://docs.github.com/en/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/basic-writing-and-formatting-syntax#alerts):

- `> [!WARNING]` when the upgrade can't be cleanly undone or carries a breaking
  change: a new `DB_VERSION` (existing data directories are refused, so the node
  resyncs from a checkpoint), a change to the slashing-protection record, removed
  or renamed CLI flags, changed defaults, breaking API changes, a new devnet, or
  new minimum requirements (disk, CPU, execution-client version). State what
  changes and what the operator must do.
- `> [!IMPORTANT]` for what the operator needs to plan the upgrade: the measured
  duration, downtime and disk use of a migration or resync, and whether rolling
  back to the previous version works. A validator client that rolls back must take
  its current slashing-protection record with it: restoring an older copy can lead
  to a slashable signature. The record is `slashing_protection.sqlite`, with
  `slashing_protection.sqlite-wal` when a crash left one. Releases up to
  v3.0.0-rc.4 kept it in `slashing_protection.json` and cannot read the database,
  so going back to one of them means exporting the history first (see
  [`validator` flags](docs/cli.md#validator-flags)).

Drop an alert that doesn't apply. If there is no migration, resync or breaking
change, say so in one line, along with the rollback behavior. Keep the space after
`>` (`> [!WARNING]`, not `>[!WARNING]`) and leave a blank line between alerts so
each renders separately.

Take every number from a measurement of this release, and state the network and
hardware it was measured on. List only the clients this release was tested with.

```markdown
<!-- release candidates only, generated: the [!NOTE] Release Candidate banner -->

<Headline change in one or two sentences.> <Whether a resync or migration is required.>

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

<!-- generated: ## Quick Upgrade -->

<!-- generated: ## Binaries, Images & Verification -->

## What Changed

### <Domain>

- <User-facing behavior that changed.>

## Ecosystem Compatibility & Known Limitations

- **Execution clients**: <clients and versions tested, e.g. ethrex, Geth, Nethermind, Besu, Reth, Erigon>.
- **Validator clients and DVT**: <clients and versions tested, e.g. ethlambda, Lighthouse, Prysm, Teku, Nimbus, Lodestar, Vero>.
- **Known limitations**: <issue and workaround>.

<!-- generated: ## Full Changelog -->
```

### 6. Update the Homebrew formula

The `ethlambda` formula in [lambdaclass/homebrew-tap](https://github.com/lambdaclass/homebrew-tap)
builds from the final tag's source tarball. Apple silicon gets a bottle instead,
repackaged from the release's `ethlambda-macos-aarch64` binary, so it installs
the same binary the release ships; every other platform builds from source. The
bottle is attached to a tap release tagged `ethlambda-vX.Y.Z`, because the tap's
bare `vX.Y.Z` tags are ethrex's.

Set the released version once; the commands below are then copy/paste:

```bash
export V=X.Y.Z   # no `v` prefix
```

1. Hash the source tarball. GitHub generates it from the final tag, so the tag
   must be on the tested commit (step 5) before this hash is taken:

   ```bash
   gh release download "v$V" -R lambdaclass/ethlambda --archive=tar.gz
   shasum -a 256 "ethlambda-$V.tar.gz"
   ```

2. Build the bottle from the release binary and hash it. The `ethlambda`
   directory is the bottle root, laid out as `ethlambda/<version>/bin/ethlambda`:

   ```bash
   gh release download "v$V" -R lambdaclass/ethlambda -p ethlambda-macos-aarch64 -p SHA256SUMS
   shasum -a 256 -c --ignore-missing SHA256SUMS
   chmod +x ethlambda-macos-aarch64
   mkdir -p "ethlambda/$V/bin"
   mv ethlambda-macos-aarch64 "ethlambda/$V/bin/ethlambda"
   # Keep macOS extended attributes (quarantine, provenance) out of the archive.
   tar --no-xattrs --no-mac-metadata -czf "ethlambda-$V.arm64_sonoma.bottle.tar.gz" ethlambda
   shasum -a 256 "ethlambda-$V.arm64_sonoma.bottle.tar.gz"
   ```

3. Create the tap release with the bottle attached. It must exist before the
   formula PR is opened, since the tap's CI installs from it. `--latest=false`
   leaves the tap's latest release on ethrex's:

   ```bash
   gh release create "ethlambda-v$V" -R lambdaclass/homebrew-tap --latest=false \
     --title "ethlambda v$V" --notes "ethlambda v$V bottle (arm64_sonoma)." \
     "ethlambda-$V.arm64_sonoma.bottle.tar.gz"
   ```

4. In the tap's `Formula/ethlambda.rb`, update the `url`, both `sha256` values
   and the bottle's `root_url`, plus the `rustup toolchain install` version if
   `rust-toolchain.toml` changed. Open a PR: its `Formula CI` installs the
   formula from the bottle and from source on macOS Sonoma, and `brew test-bot`
   builds it on Linux and on Apple silicon macOS. test-bot skips Intel macOS,
   which has no `rustup` bottle, so no CI builds the formula there.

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

Open a PR from `release/vX.Y.Z` into `main` and merge it.

Merging does not change where the next release's changelog starts. `main` only
squash-merges, so the `vX.Y.Z` tag never enters its history, and the changelog
keeps counting from the commit `release/vX.Y.Z` was cut from (`git merge-base`).

## Distribution channels

Releases are published to GitHub Releases, GHCR, and the
[lambdaclass/tap](https://github.com/lambdaclass/homebrew-tap) Homebrew tap
(`brew install lambdaclass/tap/ethlambda`). Not covered yet:

- **crates.io**: not possible while the workspace depends on `leanvm` from git,
  since crates.io rejects crates with git dependencies.
- **apt**: future work. It would be fed from the promoted release's binaries,
  after the release is promoted.

## Troubleshooting

**`latest` did not move after promotion.** Usually the tag rename and the
pre-release untick were saved as two edits. Go to **Actions → Release promotion →
Run workflow** and set `rc_tag` to the tested candidate (e.g. `v0.2.0-rc.1`) and
`version` to the final version (e.g. `v0.2.0`). Its `Verify promotion` job
confirms the result.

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

The workflow builds `amd64` and `arm64` images, regular and `-shadow`, and
publishes a multi-arch manifest for each tag plus a `sha-<7chars>` one for the
commit. It refuses `latest`, `unstable`, `sha-*` and version tags, which belong
to the release workflows, and any tag ending in `-shadow`, the suffix it adds
itself: enter `devnet5`, not `devnet5-shadow`.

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
