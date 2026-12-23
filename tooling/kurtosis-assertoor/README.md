# Kurtosis + assertoor battery

Starts a mainnet-preset devnet in kurtosis and runs [assertoor](https://github.com/ethpandaops/assertoor)
checks against every client pair, ethlambda included.

```
participant 1  lighthouse + ethrex                     lighthouse validator   (bootnode)
participant 2  lighthouse + ethrex                     ethlambda validator
participant 3  ethlambda beacon (supernode) + ethrex   ethlambda validator
participant 4  ethlambda beacon + ethrex               lighthouse validator
```

| Check | Playbook | What passing shows |
|---|---|---|
| Stability | `stable/stability-check` | Finality, participation, no reorg or fork churn, all nodes synced |
| Block proposals | `stable/block-proposal-check` | Every client pair (including `ethlambda` supernode and `lighthouse` VC on `ethlambda` BN) proposed a block |
| Sync | `dev/synchronized-check` | Every CL and EL pair reports synced |
| Blobs & PeerDAS | `stable/blob-transactions-test` | Every client pair proposes blocks with EIP-4844/PeerDAS blobs and propagates blob transactions |
| Custody (CGC) | `fusaka-dev/kurtosis/analyze-cgc` | Every client pair's advertised `custody_group_count` covers its active validator balances (including `ethlambda` supernode `cgc=128`) |
| Voluntary exits | `pectra-dev/kurtosis/voluntary-exits` | 4 voluntary exits (out of 512 validators) accepted via Beacon API and propagated |
| Consolidations | `pectra-dev/kurtosis/el-triggered-consolidation` | EIP-7251 EL-triggered consolidation (`8 -> 9`) submitted and confirmed |

The devnet comes from `ethpandaops/ethereum-package`, which has `cl_type: ethlambda`
and `vc_type: ethlambda`. It is pinned to a commit in
`.github/workflows/kurtosis_assertoor.yml` (`ETHEREUM_PACKAGE_REF`).
Assertoor's image and the three playbook URLs are pinned to one assertoor commit
in `network_params.yaml`; bump them together.

## Run it locally

Needs Docker and the kurtosis CLI (CI uses 1.23.0). From the repository root:

```bash
git clone https://github.com/ethpandaops/ethereum-package.git /tmp/ethereum-package
git -C /tmp/ethereum-package checkout 90d0f4e795cd4c3298753b428bb588ed7999d4da

kurtosis run /tmp/ethereum-package --enclave ethlambda-assertoor \
  --args-file tooling/kurtosis-assertoor/network_params.yaml

url=$(kurtosis port print ethlambda-assertoor assertoor http)
tooling/kurtosis-assertoor/scripts/wait-assertoor.sh "$url" 7
open "$url"                                   # assertoor web UI

kurtosis enclave rm -f ethlambda-assertoor
```

To test a local build, set the ethlambda entries' `cl_image` and `vc_image` in
`network_params.yaml` (default `ghcr.io/lambdaclass/ethlambda:unstable`).
Expect about an hour: the stability check waits for finality at 12 s slots.

## In CI

`.github/workflows/kurtosis_assertoor.yml`:

| Trigger | Image under test | Batteries |
|---|---|---|
| push to `main` | `ghcr.io/lambdaclass/ethlambda:sha-<7>`, waited for up to 75 min until `docker_publish.yaml` pushes it | assertoor and Commit-Boost |
| pull request touching this directory or the workflow | `ghcr.io/lambdaclass/ethlambda:unstable` | Commit-Boost only |
| manual dispatch | the `image` input, else `unstable` | `battery`: `assertoor`, `commit-boost` or `both` (default) |

Assertoor does not run on pull requests because it takes about half an hour. To
test a change to it before it merges, dispatch the workflow on the branch:
`gh workflow run kurtosis_assertoor.yml --ref <branch> -f battery=assertoor`.

The workflow rewrites the ethlambda images with `yq`, runs the battery, and always
uploads the enclave dump and assertoor results (`enclave-dump-<run id>`) before
removing the enclave. The Commit-Boost check below runs on its own runner, next
to assertoor when both run. A failure on `main` posts the commit, each failed
battery with its failed tests or unmet conditions, and the run URL to Slack;
a pass on `main` posts a one-line notice.

## Minimal-preset batteries

Two minimal-preset batteries (6 s slots, 8-slot epochs) run the stability,
block-proposal, sync and blob checks in ~10-15 minutes, with lighthouse, ethlambda
and an ethlambda beacon node validated by a lighthouse validator client:

| Args file | Workflow | Triggers | What it adds |
|---|---|---|---|
| `minimal_params.yaml` | `kurtosis_minimal.yml` | daily, PRs touching either file, dispatch (`image`) | A fast daily check against ethrex |
| `multi_el_params.yaml` | `multi_el_interop.yml` | weekly (Sunday 07:00 UTC), PRs touching either file, dispatch (`el`, `image`) | The same devnet, with the third beacon node a supernode, once per execution client (ethrex, reth, geth, nethermind, besu), to check ethlambda's Engine API calls against each. The workflow rewrites every `el_type` with `yq`; a pull request runs ethrex and reth, and each client uploads `multi-el-<el>-dump-<run id>-<attempt>` |

To run one client by hand: `gh workflow run multi_el_interop.yml --ref <branch> -f el=geth`.
Both workflows repeat `ETHEREUM_PACKAGE_REF` and both params files repeat the
assertoor commit, so bump them with the ones in `network_params.yaml` and `kurtosis_assertoor.yml`.

## Commit-Boost check

Starts the same three participants with `mev_type: commit-boost`
(`commit_boost_params.yaml`): a flashbots mev-boost-relay, a reth-rbuilder
builder with its own lighthouse beacon node, and one
[Commit-Boost](https://github.com/Commit-Boost/commit-boost-client) PBS module
per participant, which stands in for MEV-Boost. It also starts spamoor at a
light load, since rbuilder submits no bid for a block without transactions and
a heavy load slows the relay past Commit-Boost's getHeader timeout (see the
comment in the params file). The package gives the ethlambda
beacon node `--builder <pbs url>` and the ethlambda validator client
`--builder-proposals`. There is no assertoor: the base battery already runs it on
the same participants, so `scripts/check-builder-blocks.sh` polls only the
ethlambda services' builder metrics, for up to the timeout it is given.

| Service | Metric | Shows |
|---|---|---|
| `cl-3-ethlambda-geth` | `lean_beacon_builder_registrations_total{outcome="forwarded"}` >= 1 | Registrations reach the builder through the beacon node |
| `cl-3-ethlambda-geth` | `lean_beacon_builder_payload_source_total{source="builder"}` >= 1 | The beacon node's own `produceBlockV3` took a builder bid |
| `vc-3-geth-ethlambda` | `ethlambda_validator_builder_registrations_sent_total` >= 1 | The validator client registers its validators |
| `vc-3-geth-ethlambda` | `ethlambda_validator_blinded_blocks_proposed_total` >= 1 | It signs and publishes blinded blocks through ethlambda's beacon node |
| `vc-2-geth-lighthouse-ethlambda` | `ethlambda_validator_blinded_blocks_proposed_total` >= 1 | It does the same through a third-party beacon node (lighthouse) |

Passing therefore covers the registration path, a builder block from ethlambda's
own beacon node, and ethlambda's validator client proposing blinded blocks
through lighthouse. The script writes every `lean_beacon_builder_*` and
`ethlambda_validator_*` blinded or registration series of the three services to
`<output-dir>/<service>.prom`, pass or fail, and rewrites `failed.txt` with the
unmet conditions after every evaluation, so a cancelled run still says what was
missing. It stops at once, with exit status 2, if a service has no `metrics`
port: the service names depend on ethereum-package's naming and on the
participant order, and a mismatch is a setup problem, not a slow builder.

The relay, builder, PBS and spamoor images are pinned by digest in
`commit_boost_params.yaml` (the package's defaults are floating tags).

### Run it locally

The default image (`:unstable`) has the builder support. To test a local build,
`make docker-build DOCKER_TAG=<tag>` tags it `ghcr.io/lambdaclass/ethlambda:<tag>`;
set that as the `cl_image` and `vc_image` of the ethlambda entries in
`commit_boost_params.yaml`. Kurtosis uses an image that exists in the local
Docker daemon and only pulls a missing one (`kurtosis run --image-download`,
default `missing`), so no setting is needed; do not pass `--image-download
always`. From the repository root:

```bash
git clone https://github.com/ethpandaops/ethereum-package.git /tmp/ethereum-package
git -C /tmp/ethereum-package checkout 90d0f4e795cd4c3298753b428bb588ed7999d4da

kurtosis run /tmp/ethereum-package --enclave ethlambda-commit-boost \
  --args-file tooling/kurtosis-assertoor/commit_boost_params.yaml

tooling/kurtosis-assertoor/scripts/check-builder-blocks.sh \
  ethlambda-commit-boost 40 /tmp/builder-results

kurtosis enclave rm -f ethlambda-commit-boost
```

### In CI

The `commit-boost` job of `.github/workflows/kurtosis_assertoor.yml` runs on
every trigger in the table under "In CI" above: in parallel with assertoor on a
push to `main`, alone on a pull request (it takes 10 to 15 minutes), and on a
dispatch unless `battery` is `assertoor`. It runs the package at the base battery's pin
(`ETHEREUM_PACKAGE_REF`), which has ethlambda's builder flags
(ethpandaops/ethereum-package#1515), and it uploads
`commit-boost-enclave-dump-<run id>`.

### Upstream workaround

Commit-Boost's PBS requires `SECONDS_PER_SLOT` in the chain config, and the
genesis generator now writes only `SLOT_DURATION_MS`. `mev_params.commit_boost_config`
in `commit_boost_params.yaml` therefore gives the chain explicitly (`chain_id`
has to be a hex string). Drop it once either upstream is fixed; until then the
explicit chain must change with the network parameters.

### Startup noise

The Commit-Boost PBS modules start after the consensus clients, so at startup
ethlambda's beacon node logs "Builder is not answering" and its first
registration batch fails. The validator client re-sends registrations every
epoch, so this clears within an epoch and is not a failure.

From epoch 4 until the chain first finalizes, the beacon node builds locally and
counts `lean_beacon_builder_fallback_total{reason="no_finality"}`: like
Lighthouse, it skips the builder when the proposal is more than 3 epochs past
the finalized checkpoint, and the genesis checkpoint counts as one.
