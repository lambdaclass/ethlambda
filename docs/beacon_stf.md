# Beacon Chain state transition

The `beacon` module of `ethlambda-state-transition`
(`crates/blockchain/state_transition/src/beacon/`) implements the Ethereum
**Beacon Chain** consensus specification,
[`ethereum/consensus-specs`][specs], phase0 through heze.

This is not the Lean consensus protocol the rest of the crate implements. The two
sit in one crate for the reason their types sit in one crate: a caller
dispatching on a state's fork can then reach either chain's rules without the two
living in separate dependency trees. They share nothing else. Nothing above
`beacon` in this crate reads anything inside it, and nothing inside it reads
lean's own modules.

The containers, presets, configuration and primitives this module transitions are
in `ethlambda-types`, under its own `beacon` namespace, because
`ethlambda-storage` persists them and this crate depends on `ethlambda-storage`,
so they cannot live here without a dependency cycle. What lives here is the
behavior: the state transition, the fork choice store, the helpers, and the
KZG module (`bls` is re-exported from `ethlambda-crypto`; see
[Cryptography](#cryptography)).

`blst`, `c-kzg` and `num-bigint` are therefore on the lean binary's dependency
path, since `ethlambda-blockchain`, `ethlambda-rpc` and `ethlambda-test-fixtures`
all depend on this crate. The module is not feature-gated; that is the accepted
cost of holding both chains' rules in one place.

The types are re-exported at the paths they had when they were defined here, so
`crate::beacon::containers`, `crate::beacon::preset` and `crate::beacon::config`
still resolve, and
`ethlambda_state_transition::beacon::containers::X` and
`ethlambda_types::beacon::containers::X`
are one type by one name. Two definitions travel in the other direction, for the
same reason they moved: `fork_choice` re-exports `LatestMessage` and `PowBlock`,
which `ethlambda-storage` persists, and `helpers::misc` re-exports
`compute_fork_data_root`, which the networking crate's fork digest is built on.

One consequence reaches every match in the module. `ethlambda-types` gives
`BeaconState`, `SignedBeaconBlock` and `ForkName` a `Lean` variant, so that one
`BlockChainServer` can dispatch on a single state type instead of existing once
per chain (and storage can take a single block type), and every match on any of
them needs an arm for it.

In `ethlambda-types` the boundary is a convention, not a type-level guarantee.
Every accessor that reads a beacon-only field answers the `Lean` variant with a
panic naming the accessor. What both chains have answers it for real:
`fork_name`, the SSZ operations (`from_ssz`, `to_ssz`, `hash_tree_root`, since
every variant is an SSZ container whichever chain it belongs to), and the
genesis identity (`genesis_time`, `genesis_validators_root`) that checkpoint
sync and resume compare on either chain; the tree-backed-field plumbing is a
no-op or `None` on lean. What keeps a lean state away from the rest is the
single `match` on `fork_name()` at the top of each handler, so a lean state that
slips past one fails as a named panic rather than a silent wrong answer. `ForkName::Lean` is deliberately absent from
`ForkName::ALL`, which is what `parse`, `previous` and `next` search: that keeps
`parse("lean")` and `Gloas.next()` at `None`, so a fork upgrade cannot walk off
the end of the schedule into lean, which is not a point on the Beacon Chain's
fork timeline. `Lean` is declared last, so the derived `Ord` puts it after every
beacon fork and a `fork >= ForkName::X` gate reads as true for it; a gate that
must be false for lean (`has_payload_envelopes`, say) is an explicit match
instead.

No lean value can
reach this module: a fixture case's fork is parsed from a directory name and
`ForkName::ALL` has no lean entry, and a beacon block or a deposit set produces a
beacon state. So those arms panic and name themselves, through
`lean_state_unreachable`, `lean_fork_unreachable` and `lean_block_unreachable`
(`src/beacon/lean_boundary.rs`, worded as `ethlambda-types`' own functions of
those names, which are `pub(crate)` there and cannot be imported) and
`lean_is_not_a_fixture_fork` in the spec tests, rather than widening signatures to
a `Result` no correct caller could ever see. They are functions rather than a
macro, `#[cold]` and `#[track_caller]`, so the panic still reports the arm that
reached it rather than `lean_boundary.rs`. They are named arms rather than a
catch-all `_`, so a real fork added to the enum still breaks every match that has
to grow an arm for it.

Correctness is defined by the released spec test fixtures, pinned in the
`Makefile`.

## Running the tests

```bash
make consensus-spec-tests   # download the fixture tarballs (mainnet and minimal)
make cryptography-specs     # download the BLS/KZG test vectors
make test-beacon            # build and test once per preset
```

`make test-beacon` is the two per-preset targets, `test-beacon-mainnet` and
`test-beacon-minimal`, run one after the other. Either can be run on its own,
which is what CI does: the presets get a job each, so the two build and run
concurrently instead of end to end.

A run reads its own preset's tree and opens nothing else.
`CONSENSUS_SPEC_TESTS_CONFIGS` narrows the download to that, and CI sets it.
Locally the default fetches both, so both presets can be run without
re-downloading. The BLS and KZG vectors are a separate, preset-independent
download: consensus-specs shipped them itself, under a `general` config,
through v1.7.0-alpha.12, but v1.7.0-alpha.13 (consensus-specs #5398) moved them
to `ethereum/cryptography-specs`, which `make cryptography-specs` fetches into
its own `cryptography-specs/` tree.

The download is stamped with the release it came from and the configs it holds
(`consensus-spec-tests/.version-<version>-<configs>`), so changing either wipes
the tree and fetches afresh. Without the version in that name a bump would be a
silent no-op: the extracted directories already exist, so `make` would consider
them current and both presets would report green against the old fixtures.
Without the configs, a narrowed download would mark a tree missing one preset as
complete, and that preset's next run would fail on a missing directory rather
than fetching what it needs. The wipe matters as much as the re-download, since
the tarballs unpack side by side into one directory, and layering a new release
over an old one would keep cases the new one deleted.

`make test` covers the whole workspace, in two halves, and still needs no
fixture download. The halves are all that `test-node`'s `--exclude` flags do;
nothing is dropped to keep the beacon suite out. Two gates keep it that way,
both tied to the `beacon-spec-tests` feature that `make test-beacon` turns on:

- The `beacon_spec_tests` target declares `required-features =
  ["beacon-spec-tests"]`, so `cargo test` skips building it entirely.
- The BLS and KZG fixture vectors are unit tests inside the module, which no
  target gate reaches, so each carries
  `#[cfg_attr(not(feature = "beacon-spec-tests"), ignore = ...)]`. They report as
  ignored rather than disappearing, which is why `make test-beacon` also passes
  `--lib`: 15 tests would otherwise never run.

Neither gate touches the module itself, which always compiles. What they stand
for is the fixture tree, not the code.

`ethlambda-blockchain` has a `beacon-spec-tests` feature of its own, gating the
chain actor's fixture-driven tests: the gloas envelope cases in
`beacon_envelope.rs`, unit tests in its `--lib` target that read
`consensus-spec-tests`, and the `light_client_collection` target, which runs the
`light_client/data_collection` vectors (minimal only). Without the feature the
first report as ignored and the second is not built, so a plain `cargo test`
still needs no download. Both `test-beacon-*` targets select both packages with
both features (the minimal build is then a subset of the mainnet one, which the
two CI jobs' shared cache relies on), and the preset-independent `--lib` tests
run in `test-beacon-mainnet` alone. Selecting both packages also unifies
`ethlambda-blockchain`'s dependency and dev-dependency features into the spec
suite's build, so a feature that changes what the state transition or the
crypto does (a mock, a skipped verification) must never be enabled from
`ethlambda-blockchain`: the spec suite would run with it and still pass.

## Layout

| Module | Holds |
|--------|-------|
| `preset` | Preset values, mainnet or minimal, selected once per process |
| `preset_sized` | SSZ lists, vectors and bitfields bounded by a preset value |
| `config` | Runtime configuration: fork schedule, churn limits, blob schedule |
| `constants` | Values the spec fixes outright: domain types, flag weights, sentinels |
| `fork` | `ForkName`, ordered oldest to newest |
| `primitives` | Scalar aliases, `Root`, and the fixed-length byte strings |
| `bls` | BLS12-381 via `blst`, from `ethlambda-crypto` |
| `kzg` | KZG via `c-kzg`, plus the two challenge functions c-kzg does not export |
| `containers` | The `BeaconState` enum, fork-invariant containers, per-fork containers |
| `helpers` | The spec's helper functions |
| `stf` | The state transition: slots, blocks, operations, epoch processing |
| `genesis` | Building a genesis state from Eth1 deposits |
| `upgrade` | Fork upgrades between per-fork state shapes |
| `fork_choice` | The LMD GHOST store |
| `gossip` | The beacon topics' gossip validation rules, run by `ethlambda-p2p` |
| `aggregate` | What the chain actor's applied-bits gate for aggregates still needs |
| `das` | Custody groups and columns (`das-core.md`), and the validator custody requirement |
| `block_production`, `gloas_block_production` | Block assembly: fulu's (blinded blocks included), and gloas's block with its envelope |
| `lean_boundary` | The three `#[track_caller]` panics for the `Lean` arm of the shared enums |

The first six are `ethlambda_types::beacon`'s, and so is `containers`; all but
`preset_sized` are re-exported by `beacon/mod.rs`. `bls` is
`ethlambda_crypto::bls`, re-exported (see [Cryptography](#cryptography)). The
rest are defined here.

Some of these modules hold rules another crate runs. `gossip` has the beacon
topics' gossip conditions, which `ethlambda-p2p` evaluates off the chain actor;
aggregates and subnet attestations are judged against the vote block's own
cached post-state (see
[Aggregate attestations](beacon_wire.md#aggregate-attestations)). So
`fork_choice::apply_verified_aggregate` is apply-only, with no committee lookup
or signature check left in it, and `aggregate` keeps just the two pieces the
actor's applied-bits gate still needs, `is_non_strict_superset` and
`max_aggregates_per_slot()`. `das`'s custody-group functions need no state and
could sit with p2p's wire code, but the `networking` fixture suite has handlers
for `get_custody_groups` and `compute_columns_for_custody_group`, and that
runner lives in this crate's `tests/beacon_spec/`, so they stay here. The
attestation-subnet backbone's subnet selection has neither reason, so it lives
with the wire code it serves, in `ethlambda-p2p`'s `beacon::subnets`.

## Three kinds of parameter

The specification distinguishes constants, presets, and configuration, and so
does this module, because they have genuinely different lifetimes.

**Presets** (`preset`) set container sizes, and they are selected once per
process at runtime, from the network's `PRESET_BASE`: one binary runs mainnet
and a minimal-preset devnet alike, as Lighthouse and Teku do.

Lighthouse gets there by making every container generic over its preset
(`BeaconState<E: EthSpec>`). That is not available here: stable Rust cannot
take a const-generic argument from a trait's associated const, and libssz's
collections take their bound as a const generic. So the preset is a
process-wide value instead (`Preset::select`, frozen by the first read), and
only what the two presets disagree on reads it:

- A value both presets share stays a constant (`preset::MAX_ATTESTATIONS`),
  compile-asserted equal in both by `shared!`, and keeps bounding its
  containers as a const generic
  (`SszList<Attestation, { preset::MAX_ATTESTATIONS }>`). A specification
  release that makes the presets disagree on one breaks the build at that
  assertion, and the name has to move to `per_preset!`.
- A value they disagree on is a function, `preset::slots_per_epoch()`,
  generated by `per_preset!`; the literals stay in `preset::mainnet` and
  `preset::minimal`, for code such as `Config::mainnet` that wants one
  preset's value whichever is running. Since a const context cannot read the
  preset, anything derived from such a value is a function too
  (`max_aggregates_per_slot()`, `sync_subcommittee_size()`).
- A container bounded by such a value takes a `Length` marker whose `get()`
  reads the active preset: `VectorOf<Root, preset::SlotsPerHistoricalRoot>`
  for the state's tree-backed vectors (`ethlambda_ssz_tree`'s `List<T, N>`
  and `Vector<T, N>` are `ListOf` and `VectorOf` over `Const<N>`, for bounds
  both presets share), and `preset_sized`'s `PresetList`, `PresetVector`,
  `PresetBitlist` and `PresetBitvector` (libssz's four with `N` read at
  runtime, and like them without serde of their own) for the rest. The
  `ssz_static` fixture cases are what check their encodings and roots against
  the specification's, under both presets.

Every entry point that owns its process selects the preset before anything
decodes against it: `ethlambda beacon` from its network's `PRESET_BASE`
(`select_preset`, during network resolution), `ethlambda validator` and
`voluntary-exit` from their beacon node's `/eth/v1/config/spec` (`adopt_preset`,
right after fetching it). A later select of the other preset fails rather than
letting containers of both shapes meet. `select` does accept the preset already
in force, so a value read ahead of the select would pass unnoticed on mainnet
(the read froze the default, mainnet, and the select names mainnet) and fail
only on a minimal network. Each of those entry points therefore calls
`Preset::require_unread` just before selecting, which makes that ordering bug a
startup failure on every network.

The `preset-minimal` cargo feature (`ethlambda-types`', forwarded by
`ethlambda-state-transition`) changes only `Preset::DEFAULT`, the preset of a
process that never selects one. That is a unit-test binary, which has no
network to read a preset from: CI's minimal-preset job runs both crates'
`--lib` tests with it. The binary never enables it, and every entry point that
touches a beacon container selects explicitly, so the default never decides
what a node runs.

Lean code reads none of the beacon preset, so the choice cannot change lean
behavior. A lean process never selects one, and its data directory records the
default, mainnet (the `preset` row; see [Metadata](data_storage.md#metadata)).

The test target is built once; `BEACON_SPEC_PRESET` picks which fixture tree a
run walks.

**Configuration** (`config`) is runtime, because the `transition` fixture suite
moves a fork's activation epoch per test case. That is the concrete reason fork
scheduling is not a preset.

**Constants** (`constants`) are fixed by the specification and vary by neither.

## Retuning a value without redefining a function

The specification expresses a retuned constant as a fresh name per fork
(`MIN_SLASHING_PENALTY_QUOTIENT`, then `..._ALTAIR`, then `..._BELLATRIX`) and
redefines the function that reads it, so each fork carries its own copy of
that function differing in one identifier. `preset::retuned`
(`crates/common/types/src/beacon/preset.rs`, reached here as `crate::preset`)
selects the value by fork instead, in four functions, so `slash_validator` and its neighbors stay a single copy each
rather than one per fork.

This is the one place in the crate where a preset value is chosen at runtime.
It is sound because none of these values bound a container: they are divisors
and multipliers in balance arithmetic, not container shape.

The minimal preset is **not** a uniformly scaled mainnet: it overrides only
*phase0's* retuned values and inherits every later fork's from mainnet
unchanged. So a value can move one way across a fork boundary under mainnet
and the other way under minimal: `INACTIVITY_PENALTY_QUOTIENT` falls from
phase0 to altair under mainnet and rises under minimal. A test asserting that
slashing gets uniformly harsher across the forks holds under mainnet and is
false under minimal, so `preset::retuned`'s own tests pin the fork-to-constant
mapping directly, which holds under both presets, rather than any numeric
relationship, which does not.

## Primitives

`beacon::primitives::Root` *is* lean's `primitives::H256`, not a second 32-byte
hash converted at the boundary, so a beacon block root reaches a store lookup
unchanged, and `beacon::primitives::HashTreeRoot` re-exports lean's convenience
trait rather than declaring its own. A beacon container needs two more types of
that family, a 20-byte address and a 256-bit integer, so `ethlambda-types`
declares `H160` and `U256` itself rather than depending on a crate of Ethereum
primitives, which would bring a second `H256` that every root would have to be
converted through. Two of the answers they give are worth knowing:

- `U256` holds the 32 little-endian bytes SSZ encodes it as, so its encoding,
  decoding and merkleization are the inner array's and cannot disagree with the
  wire. Its stored byte order is therefore the reverse of its numeric one, and
  `Ord` compares the most significant byte first. A derived `Ord` would compare
  the least significant byte first and silently invert the
  `terminal_total_difficulty` comparisons, the only thing the specification
  does with one besides carrying it.
- `H160` is composite, as every byte vector is in the specification: a list or
  vector of addresses gives each a leaf of its own, padded to 32 bytes. No
  container holds one today. `H256` is written out as a basic type instead: at
  exactly one chunk wide the root is the same, and a tree-backed list then does
  not cache a second copy of each element.

## How forks are represented

Containers that change between forks are defined once per fork as plain structs
that derive their SSZ encoding, decoding, and merkleization, and an enum wraps
them:

```rust
pub enum BeaconState {
    Phase0(phase0::BeaconState),
    // one variant per fork that changes the state's shape
}
```

Deriving the SSZ traits is the whole reason for that shape. Container
serialization and merkleization is the highest-risk code in the crate, and the
per-fork field lists are not a growing tail:

- `previous_epoch_attestations` and `current_epoch_attestations` exist **only** in
  phase0. From altair on they are absent from both the encoding and the merkle
  tree, replaced in position by `previous_epoch_participation` and
  `current_epoch_participation`, which have a different type.
- `latest_execution_payload_header` keeps its name from bellatrix on, but is a
  different container only in bellatrix, capella, and deneb; electra and fulu
  reuse deneb's shape unchanged, and gloas drops it for a block hash and the
  latest bid.
- The field count crosses a power of two at electra, so the state's merkle tree is
  five levels deep through deneb and six from electra on. The same logical field
  has a different generalized index in different forks. Gloas's state is a
  progressive container (EIP-7495), whose tree has no fixed depth at all.
- `SignedBeaconBlock::Fulu` wraps `electra::SignedBeaconBlock` rather than a
  `fulu` type of its own, since fulu changes no field of a block. It still
  needs to be its own variant: fulu changes how a block is *processed*, since
  the blob commitment limit becomes epoch-dependent, so code that dispatches
  on fork still has to tell a fulu block from an electra one even though both
  carry the identical payload. Gloas is a different case: its block body
  changes (a bid in place of a payload, payload attestations, the parent's
  execution requests), so `SignedBeaconBlock::Gloas` has a type of its own.

| Fork | State fields | HTR leaves | Depth |
|------|--------------|------------|-------|
| phase0 | 21 | 32 | 5 |
| altair | 24 | 32 | 5 |
| bellatrix | 25 | 32 | 5 |
| capella, deneb | 28 | 32 | 5 |
| electra | 37 | 64 | 6 |
| fulu | 38 | 64 | 6 |
| gloas | 46 | progressive | none |

A single container with fork-conditional serialization would have to reproduce all
of that by hand. Derived codecs get it from the struct definition, which is
checked field by field against the spec text and then verified by `ssz_static`.

Since SSZ carries no type tag, the fork cannot be recovered from the bytes, so
decoding takes it from context: `BeaconState::from_ssz(fork, bytes)`.

### Not duplicating the state transition once per fork

The cost of per-fork structs is that a naive implementation would copy every
function once per fork. Two things prevent that:

1. **Accessors for the fork-invariant fields.** About twenty of the state's fields
   are identical in every fork. One `macro_rules!` in `containers/mod.rs`
   generates their read and write accessors from a single list, and that list
   doubles as the crate's statement of which fields are fork-invariant: a fork
   that changes one moves it out of the list and gains an explicit match at each
   use site.

2. **Matching only where the spec diverges.** Functions take the enum and use
   accessors, matching on the fork only where the specification itself changes
   behavior, so a match arm can be reviewed against the spec's own diff.

### No block-body enum

`BeaconState` and `SignedBeaconBlock` are the only enums; there is no
`BeaconBlockBody` enum or a body trait. Such a type would have to grow a
method or match arm per fork-specific field or operation list, which defeats
the point of dispatching once: a caller of `body.attester_slashings()` would
still have to know which fork it is dealing with to make sense of what comes
back, since electra's attester slashings are not phase0's. What actually lets
one function serve every fork is narrower and cheaper: `process_block_header`,
`process_randao`, and `process_eth1_data` each take the handful of fields they
read directly, rather than a whole body, so validating a header does not care
whether the body it came from also carries a sync aggregate or an execution
payload. A shared step earns its genericity by needing less, not by being
handed a bigger abstraction to see through. See `stf/mod.rs`'s module doc for
the full reasoning.

### Crossing a fork boundary

`process_slots` performs the fork-boundary state upgrade itself, inside its
slot loop, at the first slot of the activation epoch, looping again in case a
single configuration activates two forks at the same epoch. `state_transition`
checks the block's fork against the state's own only *after* calling
`process_slots`, not before: a block at the first slot of an activation epoch
is legitimately post-fork shaped while the state arriving there is still
pre-fork, which is exactly what a fork transition consists of. Checking first
would reject every legitimate fork-boundary block and make crossing a fork
impossible.

## Registry and balances

`validators` and `balances` hold one entry per validator, about 2.4M on
mainnet, so they dominate both the cost of a state root and the memory of every
cached state. They are `ethlambda_ssz_tree::List`s rather than `SszList`s (from
gloas on, `ethlambda_ssz_tree::ProgressiveList`s, described in the Gloas section
below): persistent Merkle trees in the shape of the SSZ one, modeled on the
`milhouse` lists lighthouse keeps its state in.

- **Nodes cache their hash, and states share nodes.** A state derived from
  another shares every subtree the block did not touch through `Arc`, and its
  root rehashes only the touched paths. A state decoded from storage is rebased
  onto a cached relative, so it shares memory with it too.
- **Leaves and inner nodes are page-sized.** A leaf holds a contiguous run of
  elements (32 validators, 128 balances: 1 KiB, since a block's balance writes
  are scattered and each copies its leaf), and an inner node up to 512 child
  pointers standing for nine binary levels at once. A lookup therefore crosses
  a handful of nodes rather than one per level of the registry's depth, and
  iteration walks each leaf as a slice. A composite leaf also keeps each
  element's root once hashed, and a rebuilt leaf carries over the roots of the
  elements it did not change, so one changed validator costs one validator
  hash plus a fold of the cached roots. A hashed inner node likewise keeps its
  binary levels, so its rebuilt successor rehashes only the paths of the
  children that changed. A bottom inner node and its leaves hash level by
  level, one call per level across all of them (`Tree::hash`); above them,
  changed subtrees hash in parallel. Each call goes to libssz's SHA-256
  kernel, up to four pairs at a time (`batch.rs`).
- **Writes are buffered.** `get_mut`, `IndexMut` and `push` record the new
  value (balances and participation in a `SparseMap`, a hash table sorted when
  it is applied, so the cost follows the writes and not the list);
  `BeaconState::apply_pending_mutations` folds everything buffered into
  the trees in one pass. The state transition calls it at the top of
  `process_slot`, after `process_block`, and at the end of `process_slots` (epoch
  processing runs after the loop's last `process_slot`). A root taken with
  writes pending is still correct but computed on a throwaway copy, and the
  store flushes a state before caching it, since a shared `Arc` cannot be
  flushed later.
- **A pass that writes most of a list uses the write cursor instead.**
  `List::iter_cow` (and `try_update_each`, its closure form) walks the list in
  order and copies a leaf only when a write in it changes something, comparing
  against the original at the leaf's end and keeping the original leaf, its
  `Arc` and its hash if nothing differs. Nothing goes through the buffer, so a
  full sweep avoids a map entry and a sorted copy per element. The changed leaves are swapped into the tree
  when the cursor is dropped, which rebuilds only the paths to them; a changed
  composite element's root is computed then, on the state-transition thread. Writes pending
  when the pass starts are applied first. `BeaconState::registry_mut` hands out
  `validators` and `balances` as disjoint borrows, so a pass can write one while
  reading the other. The balance application of `process_rewards_and_penalties`
  and both `process_effective_balance_updates` run this way: they move
  together, since once the rewards write bypasses the buffer, the effective
  balance pass would otherwise pay a tree descent per `balances()[i]` instead of a
  buffer hit.

The access pattern matters. `state.validator(i)` and `state.balance(i)` are tree
descents, cheap next to a hash but far from an array index, and they add up
when a helper calls them once per validator:
`get_total_active_balance` used to build the active-index `Vec` and then read
every index back, and runs several times per block (once per attestation through
`get_base_reward_per_increment`, twice per sync aggregate, once per execution
request through the churn limits). In the 2026-09-28 import profile, those
per-index reads and the repeated whole-registry scans were the largest cost left
after hashing. A loop over the registry should walk `iter_validators()`,
zipped with `iter_balances()` where it needs both; `get_total_active_balance`
now does, in one pass.

Block processing does not even pay that pass more than once per epoch. The
total is cached in `ActiveBalanceCache` (`crates/storage/src/active_balance_cache.rs`),
held by the `Store` beside the committee cache and consulted through
`ActiveBalanceCacheExt::total_active_balance`. The key is the epoch plus the
block root at the last slot of the epoch before it: effective balances are
written only by that epoch's `process_effective_balance_updates`, and every
activation or exit lands at least `MAX_SEED_LOOKAHEAD` epochs ahead, so no block
inside the epoch can move the total, and two states agreeing on that root agree
on it. The cache lives outside the state, so it adds no field to `BeaconState`
and no SSZ concern; callers with no store (spec runners, block production,
tests) hold a fresh `ActiveBalanceCache::default()`. Block processing reads it
for base rewards (attestations, the sync aggregate) and for the churn limits
of everything a block can make exit or consolidate: voluntary exits, proposer
and attester slashings, withdrawal and consolidation requests (gloas's
`apply_parent_execution_payload` included). The churn helpers take it as an
`Option`, and epoch processing (its ejections included) passes `None` and keeps
calling the uncached one-pass `get_total_active_balance`, because the key is
unsound once that epoch's effective-balance update has run. In debug builds
every hit is cross-checked against a fresh computation.

A block-processing entry point (`state_transition`, `apply_block`, every
fork's `process_block`) takes its tables as one `stf::BlockCaches`: the
committee cache, the active-balance cache, and the pubkey-index cache, which
answers `validator_index(pubkey)` (the sync committee's seats, withdrawal and
consolidation requests) without walking the registry. Fork choice passes the
`Store`'s shared tables; block production passes a fresh committee and
active-balance table but the store's pubkey table, since a fresh one would
ingest the whole registry; a caller with no store holds an
`stf::OwnedBlockCaches`. Every pubkey-table answer is verified against the
asking state, and an index found by a fallback scan is recorded, so a key the
table cannot confirm costs one scan rather than one per block. The PQ upgrade
replaces every key without changing the registry's length, so the table counts
what it has ingested per `KeyForm` and takes in the XMSS keys on the first
lookup against a PQ state.

The proposer lookup had the same shape as `get_total_active_balance` before its
cache. Before fulu, `get_beacon_proposer_index` scans the whole registry to
build the active-index `Vec`, and the specification's `process_attestation`
calls it once per attestation to pay (phase0: record) the proposer, up to
`MAX_ATTESTATIONS` times a block. Each fork's `process_operations` now resolves
it once before its attestation loop and hands it to `process_attestation`;
nothing an attestation writes is an input to it. In a `replay-era` run over
mainnet era 1422 (deneb blocks) that took a block from about 1.7 s to about
0.3 s. The header, RANDAO and sync-aggregate steps still look it up once each.

Epoch steps 1-3 (justification, inactivity updates, rewards) follow that rule
through `helpers::participation`. One walk of `iter_validators()`, in lockstep
with both participation lists' iterators (`ParticipationRef`, since the lists
are tree-backed), produces each validator's flags, its effective
balance and the balance totals (an `EpochSummary`); the three steps then run
over flat data and write back only the balances that changed. The summary lives
for those three steps only, since registry updates change what it read. The
per-block pulled-up tip needs just the totals, which `ParticipationTotals`
computes without allocating. The fixtures still call each step alone, so the
public step functions stay and each builds what it needs. The
specification-shaped implementation is kept in `participation_reference` and
`stf::epoch::altair_reference` for tests and debug builds: the driver runs it on
a clone for registries of up to 4096 validators and asserts the outcomes agree.
The leak flag is read once per step rather than once per validator, which fails
some states the specification accepts; see
[Spec Deviations](spec_deviations.md#the-inactivity-leak-check-runs-once-per-epoch-step-not-once-per-validator).

Electra, fulu and gloas go further (`stf::epoch::single_pass`): steps 2-9 (inactivity,
rewards, registry updates, slashings, pending deposits, effective-balance
updates) run in one loop over the registry, each validator on a local copy, with
the changes written back afterwards. What depends on more than one validator is
handled outside the loop: the exit-churn cursor is advanced locally in index
order, the pending-deposit queue is planned before the loop (top-ups of existing
validators inside it, deposits that create validators after it), and pending
consolidations run after it, with the effective-balance update of every
validator they name deferred until they are done. Gloas differs twice: ejections
and deposits spend separate churn limits (EIP-8061), and its builder payments
(EIP-7732) are settled between the consolidations and the effective-balance
updates, against the total active balance scanned before the loop, since the
loop has applied most of those updates by then. The genesis epoch and states
whose registry-sized lists differ in length fall back to the step-by-step path.
The debug oracle runs the specification-shaped steps on a clone and asserts the
two full states hash equal.

Gloas's `process_ptc_window` fills an epoch decided by the block at the state's
own slot, which the state cannot name yet, so `CommitteeCache` cannot key that
epoch's shuffle: the step builds its committees itself, once for all its slots,
rather than through the cache, which would rebuild the shuffle for each one. It
reads effective balances from one walk of the registry. The balance-weighted
draw behind it, the proposer lookahead and the sync committee
(`compute_balance_weighted_selection`) reads the effective balance of only the
candidates it visits, after checking that every candidate is in the registry.

### Participation lists and pending deposits

The two participation lists (`EpochParticipation`, one byte per validator,
2.4 MB each on mainnet) and `pending_deposits` (`PendingDeposits`) are
tree-backed too: `ethlambda_ssz_tree::List`s, and `ProgressiveList`s from gloas
on. As flat `SszList`s they were
re-merkleized from scratch for every state root, which profiled at most of
`BeaconState::hash_tree_root`; a block only flips flags for the validators it
attests for, so the tree rehashes the leaves holding those. Writes to the
participation lists go into a `SparseMap`, unlike the registry's `BTreeMap`: a
block writes tens of thousands of scattered entries, whose inserts cost several
times the hashing they save in a `BTreeMap`, while a dense `VecMap` allocates,
fills and scans a slot for every validator. The epoch
rotation does not buffer: it moves `current` into `previous` and builds a fresh
zeroed list. `pending_deposits` only grows at the end during a block and is
rebuilt from a `Vec` once per epoch, so a `BTreeMap` buffer fits it too.

Reads go through `BeaconState::altair_validator_lists`, which returns
`ParticipationRef`s (there is no slice to hand out); a full scan walks
`ParticipationRef::iter` in lockstep with `iter_validators`, since each `get` is
a tree descent. Element writes go through `epoch_participation_mut`, which
returns a `ParticipationMut`. The SSZ encoding is unchanged, so `DB_VERSION` is
too.

## Gloas

Five of gloas's EIPs shape this module: ePBS (EIP-7732), progressive lists and
containers (EIP-7688), proposer selection that skips slashed validators
(EIP-8045), increased exit and consolidation churn (EIP-8061), and builder
deposits and exits (EIP-8282). EIP-7843 and EIP-7928 only add payload fields
(`slot_number`, which `verify_execution_payload_envelope` checks, and
`block_access_list`). It is the one fork whose containers change shape
wholesale, so its code sits beside the pre-gloas code rather than inside it: `stf/gloas.rs` and
`stf/epoch/gloas.rs` (transition), `helpers/gloas.rs` (helpers), the gloas
section of `fork_choice.rs` (fork choice), and `containers/gloas.rs` in
`ethlambda-types`. Every gloas case that is not ignored passes on both presets.

The live follower follows gloas (`ForkName::Gloas.is_followed()`): the chain
actor imports gloas blocks and their payload envelopes, a gloas checkpoint
anchor is accepted (it starts EMPTY, with no payload known), and the clock
passing the fork epoch no longer forces the sync status to syncing. Fork choice
records the head node's payload status next to the head root
(`Store::head_payload_status`, in memory, recomputed by the first head
computation after a restart), which the envelope by-range server reads to
withhold the head's envelope while the head is the EMPTY node. The node also
serves gloas validator duties: block and envelope production, attestation and
aggregation, payload timeliness committee duties and proposer preferences (see
[rpc.md](./rpc.md)).

### The envelope pipeline in the chain actor

Order of arrival is not order of validity: an envelope can beat its block, a
block can name a parent payload that has not arrived, and the columns an
envelope's commitments need can lag both. `beacon_envelope.rs` holds each case
in a queue with its own bound, and `beacon_columns.rs` bounds the parked
sidecars of the same fork.

| Queue | Holds | Released when |
|---|---|---|
| `awaiting_import` | an envelope whose block is stored but has no post-state (pending on a parent, held for columns or for its parent's payload), checked against the stored block's bid | the block imports; evicted with the block when it is discarded and at finality; bounded by the stored blocks, not by arrival slot |
| `awaiting_block` | an envelope whose block is not stored at all | the block imports; evicted after `ENVELOPE_AWAITING_BLOCK_TTL_SLOTS`, capped per slot and per root |
| `awaiting_columns` | a consensus-checked envelope whose bid has commitments and whose sampled columns are not all stored | the last column is stored |
| `awaiting_engine` | a consensus-valid envelope the execution client gave no answer for | the per-slot redrive gets an answer (see [beacon_engine.md](./beacon_engine.md#gloas)) |
| `blocks_awaiting_parent_payload` | a block whose parent is FULL with a payload not yet verified, capped per parent | that parent's envelope verifies |

Data availability moves with the payload: a gloas block's commitments are in its
bid, so the columns gate the envelope that reveals the payload, not the block's
own import. A held block's parent envelope is requested through
`FetchRequest.needs_envelope` the moment the block is held, whatever its source:
a synced block may be a by-root answer (`BlockSource::ByRoot`) or a pending
child a cascade released, so no range batch can be assumed to bring the envelope, and p2p dedups
in-flight roots. The tick re-asks once a slot for every parent still missing
one, which is only what recovers a fetch that gave up; catch-up does not wait
for it. A block held for its parent's payload has no age limit, unlike an
envelope waiting for its block: a payload that is never revealed holds it, with
its parent's envelope re-asked every slot, until finality sweeps it.

The two envelope-before-block queues differ in who has vouched for the root.
A range batch's envelopes arrive when all but its first block are stored and
unimported, so a stored block's own bid is the authority: an envelope matching
it (`envelope_matches_bid`) goes to `awaiting_import` outside the per-slot cap,
and one contradicting it is dropped. Only a root with no stored block, which
nobody has authenticated, is held under the per-slot cap and the TTL.
Everything is swept at finality, except the finalized block's own envelope.

Fork-choice events are timed at their arrival: the store clock is advanced to
the moment an envelope, block or payload vote reached the node before its
handler runs, because the tick fires once per slot and the timeliness deadlines
would otherwise be judged at the slot's start. Payload votes already verified
in p2p are applied without a second signature check
(`apply_verified_payload_attestation`). The PTC vote vectors are not persisted
and are reseeded empty on resume; see [data_storage.md](./data_storage.md).

### The deferred payload

A gloas block has no execution payload. Its body commits to a builder's bid
(`process_execution_payload_bid`), and the builder reveals the payload later in
a `SignedExecutionPayloadEnvelope`. The payload is applied by the *next*
block: `process_parent_execution_payload` compares that block's bid against the
parent's committed one to tell whether the parent was full or empty, and for a
full parent `apply_parent_execution_payload` settles the builder's payment and
then runs the execution-layer requests carried in `parent_execution_requests`,
in that order since consensus-specs #5695, so that a builder exit request is
refused while its payment is still pending. An empty parent must carry no
requests.

`verify_execution_payload_envelope` is the checking half that used to sit in
`process_execution_payload`, and it mutates nothing: fork choice calls it on a
stored state when an envelope arrives, and only the next block changes state.
Block processing therefore takes no `ExecutionEngine`, and `process_withdrawals`
takes no payload, since the expected withdrawals are a function of the state
alone.

Execution-layer requests moved with the payload. Deposit, withdrawal and
consolidation requests, and the two builder requests, are reached only through
`apply_parent_execution_payload`; gloas's `process_operations` no longer calls
the first three. Their behavior did not change, so
`apply_parent_execution_payload` calls the fulu and electra processors instead
of keeping copies.

### Block production

`gloas_block_production.rs` assembles a gloas block and, for a self-build, the
envelope that fulfills it. `gloas_payload_inputs` decides which parent payload
the build extends, `parse_gloas_execution_requests` turns the execution
client's request list into gloas's `ExecutionRequests`, and
`pack_gloas_attestations` and `pack_payload_attestations` fill the body
(`aggregate_payload_attestations`, which the latter shares with the payload
attestation pool's `GET` endpoint, groups pooled votes into the
specification's aggregates). `assemble_gloas_block` runs the block through
gloas's `process_block` on a copy of the state for its state root and returns
the unsigned envelope beside it; `assemble_gloas_block_on_bid` does the same
around a builder's bid that `bid_is_includable` passed; and
`gloas_data_column_sidecars` builds the columns of the blobs a bid commits to.
The PTC duties read `helpers::gloas::get_ptc_assignments`, and one
`SharedPayloadAttestationPool` is shared by p2p, which fills it from accepted
gossip, and the Beacon API, whose pool `POST` adds to it and whose block
production packs from it. The serving side, `produceBlockV4`
(`crates/net/rpc/src/beacon/gloas_proposal.rs`), the envelope endpoints and the
PTC endpoints (`ptc.rs`), is described in
[Gloas block production](rpc.md#gloas-block-production) and
[Payload timeliness committee](rpc.md#payload-timeliness-committee), and the
builder market in [Builder market](rpc.md#builder-market).

### Progressive lists and the registry

EIP-7688 makes most lists in the gloas state and body progressive, merkleized
as a chain of growing subtrees (EIP-7916), and makes the big containers
progressive (EIP-7495); a progressive container has no fixed depth.
Consensus-specs #5642 gives progressive lists and bitlists limits without
changing their roots or encodings. The limited ones are
`PresetProgressiveList` and `PresetProgressiveBitlist`
(`beacon::preset_sized`), which enforce the limit on SSZ and JSON input and on
a list built in memory (`push`, `with_length` and `try_from` can fail), so
the state transition and gossip count none of them again; lists with
`LIMIT = None` stay unbounded. PQ's signature totals are no list's limit, so
`has_valid_signature_counts` still checks them. The `ssz_static` runner covers #5979's
`ssz_limit` cases: valid cases decode, match their roots and round-trip;
cases marked `valid: false` must fail to decode.

The other flat lists are libssz's `ProgressiveList`. The
exceptions stay tree-backed, through `ethlambda_ssz_tree::ProgressiveList`,
which has the same persistent nodes, update buffer and rebase as the bounded
`List` and the same method set, so a gloas or heze state shares subtrees with
its parent the way earlier ones do: `validators` and `balances`, the two
participation lists, the inactivity scores and `pending_deposits`.

The registry therefore has two list types across the forks, and an accessor
cannot return either one. The whole-registry accessors were replaced by
element-level ones on `BeaconState`: `validator_count`, `validator`,
`validator_mut`, `balance`, `balance_mut`, `push_validator`, `iter_validators`,
`iter_balances` and `validators_root`. Each dispatches once and hands back an
element, a count or an iterator. Only the few that need the list itself
(`iter_validators`, `iter_balances`, rebasing onto a cached state, pointer
equality) match on the private `Registry` enum.

### One function for both list types

The spec modifies a small part of what gloas touches, and the rest is electra's
text run against a differently typed list. Copying it would fork every fix, so
the shared functions take narrow views instead:

| View | Reaches |
|------|---------|
| `PendingQueueFields` | The deposit balance cursor and the three pending queues, on electra, fulu and gloas |
| `ChurnCursorsMut` | The four exit and consolidation churn cursors, on the same three forks |
| `gloas_state`, `gloas_state_ref` | Gloas's own concrete state, for fields only gloas has |

Both list types deref to a slice of the same element type, so a view can expose
slices and element-level methods and let electra's `process_withdrawal_request`,
`process_consolidation_request`, exit and slashing paths serve a gloas state
unchanged. The churn limit is the one input that differs: electra's cursor
functions read gloas's own limits on a gloas state, which is a fork dispatch
inside them rather than a second copy. A function gets a gloas copy only where
the spec marks it modified. The rule for choosing between the views and a
projection is the one in "A recurring bug" below: project only when the return
type must be gloas's own.

### Fork choice

Gloas gives each block two branches to weigh: *empty*, where no payload was
revealed or attested as timely and available, and *full*, where the builder's
payload was. A gloas fork-choice node is therefore `(root, PayloadStatus)`
with `Empty`, `Full` and `Pending`, where every earlier fork's node is a bare
root. Nodes are derived on demand from the block tree, each block's bid and the
set of verified payloads (`get_node_children` builds them), not stored, which
mirrors the spec's `Store`.

`ForkRules` (`PreGloas` or `Gloas`) is the other new dimension. It is derived
from an exhaustive match on a fork or a container, and it is what
`validate_on_attestation` and `update_latest_messages` read, since gloas turns
`data.index` into the payload flag and orders votes by slot instead of target
epoch. A vote's rules follow its own container, not the clock.

One head computation serves every fork: `get_head_node` builds a weight table
for the node tree in one bottom-up pass and descends over it. The current
slot's fork selects the two rules that differ: from `GLOAS_FORK_EPOCH` on,
blocks carry the payload dimension their bids give them and the proposer boost
is gated by `should_apply_proposer_boost`; before it, every block is a single
full node and the boost applies whenever it is set. A block's fork and parent
payload status are recorded at import (`BlockPayloadLink`), so the walk decodes
no block in the ordinary case; the two exceptions are in
[spec_deviations.md](spec_deviations.md). `compute_head` and the spec-literal
`gloas_get_head` are kept as the references it is tested against; the cost
argument is in the same page. The spec never describes a tree that
crosses the boundary, so that page also records the rule this module chose.
Two new handlers, `on_execution_payload_envelope` and
`on_payload_attestation_message`, join the spec's list of ways to change the
store.

Fork choice has the same problem on a longer loop: `get_head` weighs every
validator's latest vote by the voter's balance at the justified checkpoint, and
the boost needs the total balance of that state's active, unslashed
validators. Both read one
`JustifiedBalances` snapshot (`ethlambda-types`, held in the store's
`BeaconScratch`) instead of a `validator(i)` descent per vote and a registry
scan per boost. It is built from `checkpoint_state(justified)` only, keyed by
the checkpoint it came from, so a moved justified checkpoint is a miss with no
hook on the writers; it holds a zero for validators that are inactive or
slashed, and the sum of what it holds, floored at one increment. That sum
leaves slashed-but-active validators out, as `calculate_committee_fraction`
does since consensus-specs #5679 (v1.7.0-beta.4), so it is not
`get_total_active_balance`.
Equivocations stay out of it: they are store-level and can change at any time,
so they are filtered per vote. `get_weight` stays as the specification's
per-root definition, and the fork-choice fixture runner checks
`compute_weights` against it at every `checks` step.

The latest votes are stored the same way, as a dense table indexed by validator
index rather than a hash map, so the vote loop reads votes and snapshot
balances in index order. The table grows to the highest voting index, which is
why `set_latest_message` only takes indices from validated attestations (a
debug assertion bounds it).

## Heze

**Heze is followed and proposed on** (`ForkName::Heze.is_followed()`).
`containers/heze.rs` has its containers at consensus-specs `v1.7.4`
(hegota-devnet-1), with #5987's
post-quantum material sizes (80 bytes for a validator, 40 for a builder,
the first 40 unique; 160-bit keys, since leanVM 0.24), its `sweep_threshold` and
`target_index`, and #5990's `slot` (EIP-8015, EIP-8365, EIP-8483): the
state and block body without the eth1
bridge's fields, which keep their positions as inactive `active_fields` bits,
and the post-quantum registration containers with the wider
`ExecutionRequests` and payload envelope. Its state transition is written
(`stf/heze.rs`, `upgrade_to_heze`; see below), and the node follows a heze chain: gossip, fork choice, the
chain actor, storage, req/resp and the engine request take a heze block and
its envelope. It proposes on one too: `produceBlockV4`, the block and
envelope publish endpoints, the duties and vote endpoints and the validator
client serve a heze slot with heze's containers. Things to know when
touching it:

- **The payload envelope is fork-tagged**:
  `containers::SignedExecutionPayloadEnvelope` is `Gloas(..)` or `Heze(..)`,
  since heze's `ExecutionRequests` is wider and the two containers share no
  encoding. Nothing in the bytes says which one they are, so the fork comes
  from context: a gossip topic's digest, a response chunk's context bytes,
  the anchor block's fork, and in storage the fork tag of the block the row
  is keyed by. An envelope is only valid for a block of its own fork
  (`verify_execution_payload_envelope` and the gossip rule both say so; the
  bid's commitment to the requests root would tell them apart anyway).
- **So is what a proposer signs** (`containers::proposal`): `ProposedBlock`
  (the unsigned block) and the unsigned `ExecutionPayloadEnvelope`. Block
  production (`gloas_block_production.rs`) builds whichever the state's
  fork is, from one code path: the requests travel as `ProposalRequests`
  (heze's container, which gloas's widens into losslessly), and the body
  and envelope are the fork's own. On the Beacon API the fork is the
  slot's, named in `Eth-Consensus-Version` both ways; the validator client
  decodes, signs and publishes as the fork the node names, which must be
  the slot's (`ProducedBlock::from_gloas_ssz`, `EnvelopeBody`).
- The eth1 accessors (`eth1_data`, `eth1_data_votes`, `eth1_deposit_index`
  and their `_mut`s) return `Result`, and are `UnsupportedForFork` at heze.
- `BeaconState::gloas_family`/`gloas_family_mut` (`containers/gloas_family.rs`)
  borrow the fields gloas and heze share at one type, and
  `SignedBeaconBlock::execution_payload_bid` the bid both carry. Code that
  still pattern-matches `BeaconState::Gloas(..)` or compares
  `== ForkName::Gloas` does not see a heze value; the compiler only flags
  the exhaustive matches. Ask `fork.has_payload_envelopes()` for "gloas or
  later". One known leftover: the `execution_payload_bid`,
  `payload_attestation_message` and `proposer_preferences` event streams
  are tagged `gloas` at a heze slot too (`Versioned::gloas`; the event bus
  has no schedule to ask).
- `beacon::heze_test_chain` (`test-utils` feature) builds a signed heze
  chain by hand: an anchor, blocks and their envelopes, real signatures
  and block hashes. The gossip, fork choice and chain actor tests use it
  alongside the pinned release's heze fixtures.

### Heze's state transition

**Heze** is gloas with three EIPs, and its state transition is the gloas
code plus what they change, in `stf/heze.rs` and `upgrade_to_heze`. Its
fixtures run across the consensus spec runners:
`HIGHEST_IMPLEMENTED_FORK` is `ForkName::Heze`. Gossip runs gloas's rules
on a heze block and envelope, with the two registration request lists'
limits enforced at decode and checked for values built in memory; the
engine is asked about a heze payload with `engine_newPayloadV5` and
request types `0x05`/`0x06` in the list.

- The gloas block and epoch code runs on both forks' states through
  `helpers::gloas::gloas_state`/`gloas_state_ref`, which hand out the
  gloas-family view (`containers::GloasFamily`), not a `gloas::BeaconState`.
  `PendingQueueFields::Gloas` and `ChurnCursorsMut::Gloas` hold that view
  too, and serve a heze state.
- EIP-8015: `stf::heze::process_block` has no `process_eth1_data`,
  `process_operations` takes the body's lists as `stf::gloas::Operations`
  (no `deposits` for heze), and the shared epoch driver
  (`stf::epoch::gloas::process_epoch`) skips `process_eth1_data_reset` at
  heze.
- EIP-8365: `apply_pending_deposit` creates no validator with `0x00`
  credentials for a deposit made at heze or later, ahead of the signature
  check. One made before heze still creates it (#6107).
- EIP-8483: the parent payload's two registration lists are bounded and
  processed in `stf::heze::apply_parent_execution_payload`. A full parent
  from before the fork is verified against gloas's `ExecutionRequests`
  (`process_parent_execution_payload`). Nothing removes a registration: an
  exit or a consolidation keeps it, and its key stays taken (#6050).
- The rules are consensus-specs `v1.7.4`'s: a
  validator with `0x01` credentials may register (#5975), and may replace
  the rest of its material under its own key (#5956). A request whose
  `pq_data` starts with 32 zero bytes is a consolidation into the validator
  whose BLS key fills the rest, accepted only into another, active
  validator registered for itself that has not initiated an exit (#6050),
  with a zero sweep threshold, and stored
  with zeroed `pq_data` (#5987). Every write records `state.slot` (#5990).

## PQ (Izar)

**PQ** (the specification's **Izar**: consensus-specs `specs/izar` at
`v1.7.5`, ahead of the vectors, which are still `v1.7.4`'s; #6044
merged PQ Orbit into it, #6056 dropped EIP-8205; orb-devnet-2) is `izar` outside the process (`ForkName::Pq.as_str()`, the only name `ForkName::parse` takes: the
Beacon API's `version` and `Eth-Consensus-Version`) and keeps the variant name
and selector 9 inside it. It lives in
`helpers/pq.rs`, `stf/pq.rs`, `stf/epoch/pq.rs`, `upgrade_to_pq` and
`pq_block_production.rs`. **The node follows PQ** (`ForkName::Pq.is_followed()`):
gossip, req/resp, the chain actor and the Beacon API take PQ's containers, and
a loaded network may start at `IZAR_FORK_EPOCH: 0`. The validator client
signs PQ duties too (`crates/validator/src/pq/`, below).

- Validator client keys: ERC-8519 v5 `leanxmss` keystores (`pq::keystore`;
  pbkdf2 or scrypt with `dklen` 64, AES-256-CTR, the network, role, public
  key and VRF root under the checksum; the two earlier drafts' checksums are
  read with a warning) hold the ERC-8517 account seed, which `pq::erc8517`
  expands into the leanXMSS and leanVRF seeds. A key over every leaf and slot
  loads from ERC-8519's `.xmsscache` and `.vrfcache` (`pq::level_caches`). Discovered in the nested layout pq-keys writes
  (`<0xpubkey>/voting-keystore.json`) or Teku's flat one (`<0xpubkey>.json`,
  password `<0xpubkey>.txt`); a definitions entry naming a 40-byte key is a
  PQ key, never loaded into the BLS store. Both trees load from
  eth2-val-tools' key files (`pq::key_files`: `<fp>-<chain>-validator.json`
  with the ranges and `leanvm: 0.25`, `.bin`, `.xmss`, `.vrf`), found in
  `--pq-key-files-dir`, the validators directory, its parent or above the
  keystore. Checks, cheapest first (`pq::keys`' module doc): the public key's
  parameter half against the seed and range (`lean_xmss::is_key_of`), each
  cache's range against the parameters file's, the cached level against the
  key's root, and its first and last node rebuilt from the seed
  (`LeanXmssError::CacheNotOfSeed`); leanVM itself ties no root to a seed.
  Without a cache a key is built over its range on the blocking pool (the
  full range takes hours). Key files of another leanVM, earlier or later, and
  32-byte keys are refused by name.
- Each leanXMSS key's next unused leaf is a row of the slashing-protection
  database's `leanxmss_leaves` table (its key, the 40 bytes, is in
  `leanxmss_keys`; `pq::leaf_counter` holds the rules), kept in memory beside
  the watermarks. A batch appends its next leaves to `leaf_log`, as one row in
  the commit that holds its `attestation_log` or `block_log` row; a fold and a
  start replay it by maximum, so neither lowers a leaf. Every leanXMSS signature
  goes through `pq::reserve_leaves(.., PqSigning)`, under the
  slashing-protection lock: one transaction per batch of keys
  (`record_pq_signatures`: each block or attestation checked and recorded, each
  next leaf moved past its leaf), then a `ReservedLeaf` per key, consumed by its
  one signature, handed out only once that transaction returned `Ok`.
  `PqKeyStore::bind_leaf_counters` decides at startup where a key with no
  leaves starts (its doc has the table): `--init-slashing-protection`
  starts one the record does not know, past the range's first leaf (the
  registration's proof of possession) or at `--pq-first-unused-leaf`; a key
  the record holds without leaves is refused, unless it has signed history
  and both flags vouch for a first unused leaf. An EIP-8559 import raises
  the leaves in the transaction that merges the history. Do not add a way
  to sign that skips `reserve_leaves`. Blocks and attestations go through
  slashing protection in that same transaction, under the key's 48-byte
  request form (8 zero bytes, then the key; a beacon node is asked by the
  40-byte key), as does
  doppelganger protection, which at PQ withholds every signature, payload
  votes and preferences included.
- Duties (`pq::duties::PqDutyService`, its own loop beside the BLS one,
  which serves no PQ slot): proposer duties v2, attester and PTC duties by
  index; propose (leanVRF reveal, `produceBlockV3`, the block and the
  self-built envelope each leanXMSS-signed, the registry's VRF root checked
  first), attest (`SingleAttestation`), vote on the payload, and sign
  proposer preferences (none for the upgrade epoch). No aggregation, sync
  committee or BLS exit: `SigningContext` refuses every BLS signature at a
  PQ epoch (`Error::BlsAtPq`), and the BLS duty loop, its lookahead, PTC,
  sync and preference fetches skip PQ epochs. The PQ loop takes the BLS
  loop's per-slot sync check, and runs a slot's proposal beside its votes.
  An epoch's duties are taken only when the v2 proposer, attester and PTC
  answers name one dependent root (`DUTY_FETCH_ATTEMPTS`). Late in every slot
  `follow_dependent_roots` asks the v2 proposer and attester roots of both
  held epochs, and when either moved drops that epoch's duties before
  refetching them (this epoch's also clears `refreshed`, so the next slot
  refreshes first); preferences are held by `(proposal slot, dependent
  root)`, claimed before they take a leaf and claimed again while a send
  is under way (`Sent::Sending`), and the fee recipient check excuses only
  this proposer's preference under the current root.
  `BidPolicy` carries the builder flags: the boost factor goes in the
  `produceBlockV3` query, `--self-build-only` and `--builder-min-bid` are held
  against the answer before the slot is recorded or a leaf spent. Every
  unslashed validator is named in `beacon_committee_subscriptions`, for the
  node's custody. A slashed key goes through `SlashedValidators::observe_pq`,
  so `--shut-down-when-slashed` covers it.
  Crossing the fork: keys resolve off the head by their 40-byte key, and
  the node answers a `head` validators lookup naming only leanXMSS keys
  from the head advanced across the upgrade once the clock is in the epoch
  before it (`states::names_keys_across_the_pq_upgrade`), so the upgrade
  epoch's first slot resolves the keys and fetches its duties while the
  head is still heze. No lookahead into the upgrade epoch: its PTC duties
  are not served before it. Not done at PQ yet: a cache URL (key files are
  read from disk only), head-event triggers (duties run at their
  deadlines), and keymanager import of ERC-8519 keystores.
- Gossip (`gossip::pq_attestation`, PQ arms of the block, envelope, bid,
  preferences, PTC and slashing rules): one attestation subnet,
  `beacon_attestation_0` (`ATTESTATION_SUBNET_COUNT_IZAR`), carrying
  `SingleAttestation`s whose leanXMSS signature is checked on arrival; no
  `beacon_aggregate_and_proof`, sync committee, exit or BLS change topics
  under a PQ digest (`topics::exists_at`). Accepted votes join
  `Store::single_attestation_pool` and are applied to fork choice once their
  slot has passed (`pq_votes::HeldVotes`). A vote needs the voted block's
  state, read back from storage when it left the cache, and then only after
  the signature verified. The pool
  also keeps how far a submitted vote's publication got, so a resubmitted one
  is neither verified twice nor published once a peer has it. The three
  gloas-family messages that change only their signature at PQ are
  fork-tagged enums (`containers::signed`). `MetaData` v4 drops `syncnets`
  (so does `/eth/v1/node/identity`) and sets `attnets` bit 0 only, as the
  ENR does.
- Beacon API: `produceBlockV4` and `produceBlockV3` (always with its
  payload: PQ has no blinded blocks) build a PQ block from the vote pool
  (`compute_block_attestations`) with a leanVRF `randao_reveal` (the hex of
  its SSZ encoding); `publishBlockV2`, the envelope, bid, preference, PTC,
  slashing and attestation submissions take PQ's containers under
  `Eth-Consensus-Version: izar`; exits, BLS changes and aggregates are
  refused at PQ. `GET /eth/v2/beacon/pool/attestations` lists the pool's
  single votes at PQ, aggregates before it. Duties name the 40-byte leanXMSS
  key, and are computed from a PQ state, the upgrade epoch's
  `dependent_root` being the last pre-PQ block
  (`fork_choice::shuffling_dependent_slot`); sync duties are empty.
- Every signature is leanXMSS and checked on its own, never in the BLS batch;
  an attestation carries one per attester, in validator-index order.
- **`get_active_validator_indices` means the attesting set** (core and orbit)
  at PQ, so committees, the total active balance, the builder quorum and
  slashings do too. The churn limits are shares of the core's stake alone
  (`get_total_core_balance`, #6134), read through block processing's
  `ActiveBalanceCache`: activation `ACTIVATION_CHURN_LIMIT_QUOTIENT_IZAR` with no
  maximum, core entry `CORE_ENTRY_CHURN_LIMIT_QUOTIENT` (#6133), and exits and
  consolidations with gloas's quotients. An epoch processes at most
  `MAX_PENDING_DEPOSITS_PER_EPOCH_IZAR` deposits (#6120). The base reward and the proposer draw
  read the whole active stake (`get_total_active_stake`,
  `get_attesting_candidates`). A state holds three epochs' sets; asked about
  another epoch the generic accessor answers nobody.
- Fork choice and the Fast Confirmation Rule count the core's votes alone,
  through one place: `build_justified_balances` treats the core as the active
  set. Once the clock is past the fork, `pq_checkpoint` reads a pre-fork
  checkpoint at the PQ fork's epoch (`IZAR_FORK_EPOCH`).
  `on_attester_slashing` reads a leanXMSS slashing's keys from that checkpoint
  state and a BLS one's from the justified block's own; slashings of both
  shapes reach it from the wire (`WireAttesterSlashing`). A checkpoint whose
  state finalized none of the registrations the upgrade keeps cannot cross it
  (no attesting candidate). The specification raises there; as an FCR balance
  source it confirms nothing ([spec_deviations.md](./spec_deviations.md)).
- The body has no voluntary exits and no payload attestations: a validator
  exits with a withdrawal request, and PTC votes reach fork choice only through
  `on_pq_payload_attestation_message`.
- A registry record's `version` says where it came from (#6141): 3
  (`PQ_VALIDATOR_VERSION`) for a registered or deposited key, else 0, 1 or 2 by
  the validator's heze withdrawal credentials. No rule reads it.
- Registry records keep a key in its 48-byte form (8 zero bytes, then the
  key). They are built from an `XmssPubkey` only, and encoding one with
  another prefix panics rather than dropping bytes.
- A slot's committees must seat a PTC, so `CORE_SIZE + ORBIT_SIZE` (and the
  registry) needs at least `SLOTS_PER_EPOCH` validators.
- **The core size sweep** (orb-devnet-2, consensus-specs branch
  `orbit-measurements-v1.7.5`): `Config::compute_core_size(epoch)` grows the
  core from `CORE_SIZE` to `CORE_SIZE_MAX` in `CORE_SIZE_CYCLE_EPOCHS` sizes, a
  whole number of attesters a slot apart, each held for
  `CORE_SIZE_HOLD_EPOCHS` epochs, then starts again. That is 160 to 640
  attesters a slot in steps of 32 with the devnet's 4,096, 19,456, 16 and 2,
  over 32 epochs. The first epoch of a size ranks its core with no entry budget
  (`compute_ranked_core`) and the rest copy it (`starts_core_size`); the orbit
  is drawn every epoch. A cycle of 1, the built-in default, keeps `CORE_SIZE`
  and the churn rules: only a network's `config.yaml` turns the sweep on. Its
  limits are compiled in for mainnet: `ATTESTING_SET_LIMIT` 32,768 and
  `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` 1,600, over Izar's 16,384 and 576. A
  network whose peak core and orbit exceed the limit is refused at startup
  (`check_attesting_set_sizes`).
- `beacon::pq_test_chain` (`test-utils`) builds a chain with real keys,
  from a PQ genesis or across the upgrade from a heze anchor
  (`heze_anchor`; `a_chain_crossing_the_upgrade_finalizes_on_the_registered_keys`).
- **The upgrade is one fork under `IZAR_FORK_VERSION`**: a PQ state's `Fork`
  is `{heze's, IZAR_FORK_VERSION, epoch}`, `Config::fork_version`/`fork_epoch`
  answer `IZAR_FORK_*` for `ForkName::Pq` (digests, ENR, `Status`, every
  domain, both validator clients), and the fork schedule has one entry for it.
  The `PQ_FORK_*`, `ATTESTATION_SUBNET_COUNT_PQ` and `SUBNETS_PER_NODE_PQ` keys
  of files older than #6044 are only fallbacks for absent `IZAR` ones
  (`Config::settle_pq_fork_keys`, `RenamedKeys` in the binary's
  `config_file.rs`; not a serde alias, which refuses a file naming both; two
  epochs apart run at Izar's, with a warning). `/eth/v1/config/spec` reports
  none of them, the validator client reads a node's `IZAR_FORK_*` first, and
  the subnet counts' `CONFIG_ROWS` keep their `*_pq` storage keys, so no
  `DB_VERSION` bump.
- Beside EIP-8558 the fork carries EIP-8148 sweep thresholds, EIP-8390 no
  sync committees, EIP-8530 keys and consolidations applied at the upgrade, and
  EIP-8561 `MAX_EFFECTIVE_BALANCE_IZAR` 8,192 ETH. (EIP-8205's
  preregistrations left it in consensus-specs #6056.) Those rules sit inside electra's
  functions behind `fork == ForkName::Pq` (withdrawals and the sweep through
  `helpers/izar.rs`, withdrawal and consolidation requests, effective
  balances).
- **Deposits come from a new contract** (EIP-8394, #6117, #6128). PQ's
  `ExecutionRequests` has nine lists: heze's seven, its builder deposits
  renamed to `legacy_builder_deposits` (`0x03`), then `validator_deposits`
  (`0x07`) and `builder_deposits` (`0x08`), which name an XMSS key and an
  address and carry no signature. A validator deposit waits in
  `pending_validator_deposits`, the state's last field, and
  `process_pending_deposits` applies it within gloas's churn; the state has no
  `pending_deposits`. A deposit of either old contract is refunded to the
  address in its credentials (`queue_legacy_deposit_refund`): a builder
  withdrawal under `BUILDER_INDEX_DEPOSIT_REFUND`, a reserved index that no
  registry entry holds. Builder withdrawals take at most half of a payload, and
  the sweep of an exited builder keeps back all it owes. A parent from before
  the fork committed to heze's seven lists, so its bid is checked against
  those (`to_heze`), and it can hold no new deposit.
- **Attester slashings stay disabled** (#6135); see
  [spec_deviations.md](./spec_deviations.md#eip-8560-attester-slashings-disabled).
- The PQ registry element (`pq::Validator`) keeps the shared record in
  memory with `withdrawal_credentials` set to `pq::NO_WITHDRAWAL_CREDENTIALS`
  (`0xff` x 32), beside `version`, `execution_address` and
  `max_effective_balance` (the specification's `sweep_threshold` until
  #6023; a deposit or the upgrade sets it; the JSON field follows
  the new name); on the wire it is Izar's eleven-field progressive
  `ValidatorRecord`. The credential helpers (`has_*_withdrawal_credential`,
  `withdrawal_address`) `debug_assert` they never see the sentinel; at PQ
  read `BeaconState::pq_validator(index)`'s `execution_address()` and
  `max_effective_balance()` (the effective balance's ceiling) instead. A
  validator with a zero execution address is never withdrawable, partially
  or fully (#6019): its balance stays locked in the state.
- Legacy keys (`compute_legacy_xmss_pubkey`) are the BLS key's first 40 bytes
  (#6111), and its legacy VRF root is zero (#6109). A builder exit request
  naming a BLS key is ignored, and gossip and block production compare a
  request's whole 48-byte key with the builder's prefixed one
  (`names_builder`, #6020).
- The upgrade (Izar's `fork.md`, #6050): never writes the heze state.
  Registered keys and thresholds go to every validator with a finalized
  registration for itself, exiting or not, and to every non-exiting builder
  with one, finalized or not; everyone else gets keys derived from its BLS
  key (`is_legacy_validator`). Then, on the new state and in this order:
  pending consolidations in queue order and registered ones in list order,
  without churn, from activated, unslashed sources into registered,
  non-exiting targets, each moving what fits below the target's threshold
  less the source's pending partial withdrawals (no pending consolidation
  survives); legacy validators' partial withdrawals dropped; legacy
  validators exited, withdrawable no sooner than the full delay; builder
  payments settled against the heze state's quorum; pending deposits refunded,
  a top-up's to its validator's address if it has one; effective balances
  updated. The upgrade's cases, one by one, are `upgrade.rs`'s
  `izar_case` tests; the request rules (address, duplicate key,
  overwrite) are heze's own tests.

## Fast Confirmation Rule

`beacon::fast_confirmation` implements the Fast Confirmation Rule (FCR) of
consensus-specs' `phase0`, `bellatrix` and `gloas` `fast-confirmation.md`, at
the pinned release. Its `fast_confirmation` fixtures (minimal only, altair
through heze) are collected by `tests/beacon_spec/fast_confirmation.rs`, which
would replay them with the fork-choice runner and, at each `checks` step
naming a `confirmed_root`, run `on_fast_confirmation` and compare every FCR
variable and `safe_execution_block_hash`. Every v1.7.4 vector is
generated with BLS ignored (`bls_setting: 2`), with stub signatures that are
not curve points, and signature checks are never switched off, so each is
reported as ignored instead. Until a release ships signed vectors, the rule is
checked by its unit tests only.

- **Shape.** One Rust function per specification function, named as the
  specification names it. `FastConfirmationStore` is the specification's own
  store: a borrowed fork-choice `Store` plus the six variables. The variables
  live in the `Store` between runs (`Store::fast_confirmation`, beside the rest
  of the beacon fork-choice scratch), with the slot of the run that wrote
  them; only the reported confirmed root is persisted. What one run computes
  once and every later function reads (the head and pulled-up head states,
  committees, per-slot sums, balance sources, scores) is kept in a private
  `RunContext`, with interior mutability so the specification's
  `&store`-shaped functions keep a shared borrow.
- **When it runs.** Once per slot, in the beacon actor's tick, after the clock
  advance, the deferred aggregates and the head recompute (so past slots'
  attestations are applied) and before `forkchoiceUpdated`, whose safe block it
  decides. Not on imports, which recompute the head many times a slot. A
  second run for a slot (a tick that fired while the wall clock still read the
  slot before) is not run. It is skipped, and reset, while the head is more
  than 32 slots behind the wall clock (the `head` event's gate): the rule
  assumes synchrony from the start of the previous slot. It is skipped, too,
  when the tick is handled past the slot's attestation deadline, which the
  specification sets for `update_fast_confirmation_variables`.
- **Missed slots.** The variables must be updated in every slot (the observed
  checkpoints rotate only in an epoch boundary's own slot, and
  `previous_slot_head` must be the previous slot's head), so a run whose
  previous run was not in the slot before starts over from the finalized
  checkpoint, as the rule's initialization does. The root last reported is
  dropped, not handed to the restart rule below: a missed slot is itself a
  sign the synchrony the rule assumes did not hold, so the safe block falls
  back to the finalized one until the rule confirms again. A failed run resets
  the rule the same way. How often that happens on a live node is not
  measured; each one is logged.
- **Across the PQ upgrade.** Balance sources are read where the specification
  reads them, per block checked, so an empty chain reads none. An observed
  checkpoint from before the upgrade is read at `IZAR_FORK_EPOCH`, its state
  advanced across the upgrade. If that state finalized none of the
  registrations the upgrade keeps, it cannot cross (no attesting candidate),
  and the source confirms nothing rather than failing the run. The
  specification raises there; see `docs/spec_deviations.md`.
- **Outputs.** The `fast_confirmation` Beacon API event, after every run, and
  the engine's safe block hash (`get_safe_execution_block_hash`), which falls
  back to the finalized block while the confirmed one is off the head's chain
  (an import can move the head between two runs).
- **Cost.** A run reuses what the fork choice already keeps, so most runs cost
  about what the head computation does:
  - Balance sources are the store's per-checkpoint balances
    (`fork_choice::checkpoint_balances`, the cache the head's justified
    balances come from), which also carry the active set's figures
    (`JustifiedBalances::active_balance`, `total_active_balance`). A registry
    pass is paid once per checkpoint, at the boundary import, not per run. The
    pulled-up head state's balances are the current target's, exact while no
    validator was slashed in the current epoch (the head state's
    `slashings[current_epoch % EPOCHS_PER_SLASHINGS_VECTOR]` is still zero);
    otherwise they are built from the state for that run.
  - Attestation scores are the proto-array's `PENDING` subtree totals
    (`Store::proto_array_weights`) when the source is the justified
    checkpoint's, read with the head's own snapshot, rule set and window so the
    array never rebuilds for it. Only the previous epoch's source, at an epoch's
    first slot, folds the latest messages (foldhash-keyed).
  - Committee weights are per-slot sums memoized for the run; a range across an
    epoch boundary sums its earlier epoch's slots less the members its later
    part counts, and equivocators are a bitmap collected once per slot.
  - `get_current_target_score`, reached only in an epoch's first slots, walks
    only the roots voted for in the current epoch, once per run. Walking every
    vote's root decoded a whole block per parent hop for votes below the live
    index, and took over a second on mainnet; a vote from another epoch never
    names the target, so skipping it changes no result.

  At a million validators (`fast_confirmation_timing`, an ignored benchmark in
  the module) a run takes about 0.5 ms mid-epoch against the head
  computation's 0.08 ms, 2 to 3 ms in an epoch's second and third slots, and
  about 14 ms in its first, as the head computation's once-an-epoch
  proto-array rebuild does. `lean_beacon_fast_confirmation_time_seconds` times
  a run.
- **Restart.** The reported confirmed root is persisted when it changes. The
  first synced run of a process holds the root the previous process
  persisted (a restart within a process, after a missed or failed run, holds
  nothing), and every run asks
  `get_restart_resilient_confirmed_root` about it until the rule's own answer
  wins, at which point it is dropped. As in the specification, that function
  only decides what is reported (the event and the safe block); its answer is
  never written into the rule's own `confirmed_root`, so the rule extends its
  own confirmation chain with the observed checkpoints it actually has.
- **Tests.** The release's vectors are collected but ignored (see above), so
  what checks the rule is the pyspec scenarios ported as unit tests in the
  module, on a store built directly (see the comment above them for what they
  emulate and which scenarios are not ported).

## Macros and traits

The `macro_rules!` that replace boilerplate which would otherwise run to hundreds
of near-identical lines went to `ethlambda-types` with the definitions they
generate, among them the fork-invariant state accessors and the per-fork
dispatch ladders in `containers`, the byte strings' hex encoding in
`primitives`, and `preset`'s `shared!`, `per_preset!` and `length_markers!`. What is left in this module is
a handful of local helpers. No procedural macros beyond the SSZ derives, and no
trait abstracting over BLS or KZG backends.

## Cryptography

`bls` wraps `blst`, and `kzg` wraps `c-kzg` with the `eip-7594` cell and column
functions fulu needs, both matching the versions ethrex uses. `bls` lives in
`ethlambda-crypto` and is re-exported here as `beacon::bls`: the attestation
pool `ethlambda-storage` keeps for `Store` aggregates signatures, and storage
cannot depend on this crate, which depends on it.

**No signature check is ever switched off, in the node or in a test.** Do not
add a cargo feature, flag, global or thread-local that makes a check answer
"valid" without checking, even one meant only for fixtures generated with BLS
off (`bls_setting: 2`). Cargo unifies features across a workspace build, and a
test-only toggle is one mistaken call away from a live code path, so such a
switch could easily end up skipping checks in a production build, a node that
accepts forged signatures. To test the other checks without signatures, split
the code instead: the signature checks in one function and the rest in another,
so a test calls the half it needs and production calls both. Fork choice's
`verified_attesting_indices` and `attesting_indices` already work this way,
sharing one body; block processing is not split yet, so until it is, a fixture
that needs signatures off is reported as ignored by name (see [Status](#status)).
The one reveal the state transition mixes in unchecked is block production's
under the Beacon API's `skip_randao_verification` (`RandaoVerification::Skip`),
whose reveal is the point at infinity and verifies against no key.

Two details worth knowing:

- Every BLS function re-validates its inputs on each call rather than trusting a
  wrapper validated once. `BlsPubkey` is deliberately unvalidated on construction,
  because deposit processing has to be able to hold a key that never validates, so
  nothing upstream guarantees a key is a subgroup-correct point.
- `compute_challenge` and `compute_verify_cell_kzg_proof_batch_challenge` are
  implemented directly from the spec rather than called, because c-kzg keeps them
  as private steps of its own proof routines yet both have their own fixture
  handlers.

## Fixture suites

`consensus-spec-tests/tests/<config>/<fork>/<runner>/<handler>/<suite>/<case>/`,
where `<config>` is the preset name. Container files are `.ssz_snappy`: SSZ
compressed with *raw* snappy, not the framed format. The BLS and KZG vectors
live in a separate tree, `cryptography-specs/tests/<kind>/<handler>/<case>/`,
flatter still: no fork and no suite level, since neither is preset- or
fork-dependent.

Runners discover their cases from disk rather than listing them, so a fixture
release that adds cases needs no code change. Two properties are deliberate: a
suite that matches no case **fails** rather than reporting green, and a container
or fork pair with no implementation yet is counted and printed rather than passed
over silently, so the output never implies more coverage than exists.

`value.yaml` goes unread in `ssz_static`. Using it would need a serde
implementation for every container and would pin down nothing that the serialized
bytes and expected root do not already. The `LightClient*` containers are the
exception: they all deserialize, so their cases read it as well, which checks
their JSON field names against the specification's.

## Performance

The mainnet spec suite went from 1576s to about 106s. Two causes:

1. `sha2`'s `asm` feature selects the CPU's SHA-256 instructions. Without it,
   `sha2` compiles the portable scalar backend on aarch64 regardless of what
   the CPU supports, and merkleization is almost entirely SHA-256
   compressions, so a spec fixture case running two whole-state
   merkleizations feels the difference more than anything else does.
2. Every fixture case is its own test, so the harness runs them concurrently at
   one case per work item. That is finer-grained than a suite-per-test layout
   could balance, where the slowest suite alone set the wall clock.

CPU time and wall clock separate the two cleanly, since running work in
parallel cannot reduce the total CPU time it takes:

| Measure | Before | After | Factor |
| --- | --- | --- | --- |
| CPU time | 3041s | 928s | 3.3x, the hardware SHA-256 |
| Wall clock | 1576s | 106s | 14.9x, both causes together |

So parallelism accounts for the remaining 4.9x, taking the run from two of
eleven cores busy to about eight. The 3.3x understates the hashing change,
because the later run does strictly more work: `transition` went from failing
immediately to running every case.

## Epoch-transition precompute

The first block of an epoch used to run `process_epoch` inline on the import
path (`fork_choice::on_block`, then `process_slots`), followed by the rehash
the state-root check needs. The beacon chain actor now does that work ahead of
time, on a blocking worker, and the import resumes from the result.

| Step | What happens |
| --- | --- |
| Trigger: head | An import leaves a block at the last slot of epoch `E` as head: precompute `(E+1, head_root)`. Covers a late last-slot block. |
| Trigger: timer | Three quarters into the last slot of `E` (derived from the configured slot duration), if nothing for the current head is cached or running: precompute from the head, which is an earlier block when the last slot was skipped. |
| Gate | Skipped while the sync tracker says syncing. The head trigger skips a head more than a slot behind the wall clock; the timer trigger skips a head before `E`'s first slot, since the tracker reports a stalled network as synced and advancing such a head would replay every epoch it missed. Either way a worker crosses one epoch boundary at most. At most one worker runs; a key already cached is not recomputed. |
| Work | Clone the head state, `process_slots` to the first slot of `E+1`, flush pending writes, `hash_tree_root` (so the tree nodes' hashes are memoized), send the state back to the actor. A state the worker joins instead (see Store) was advanced by `process_slots` alone, so the worker runs `hash_tree_root` on it before sending it: the tree nodes memoize their hashes through the shared `Arc`, so that warms the cached entry itself, and `process_slots` still runs once. The worker reports to the actor however it ends; one that panics reports a failure, which frees the actor's one worker slot for the next epoch. |
| Store | The store's state cache under `CacheKey::CheckpointState { epoch: E+1, root: head_root }`. `fork_choice::checkpoint_state` derives the same value for that checkpoint (the checkpoint block's post-state advanced to the epoch's first slot), so attestation targets for `E+1` hit it too. The worker advances through the store's checkpoint single flight (`Store::advance_checkpoint_state_shared`), so a Beacon API duty or attestation data request for the same key joins it, or it joins theirs, rather than either running a second epoch transition. |
| Consume | `on_block` looks up `CheckpointState { block_epoch, parent_root }` when the parent's slot is before the epoch's first slot and the block is at or after it. A hit clones the entry, advances any remaining skipped slots, and applies the block with `stf::apply_block`; the post-state is identical to the inline path's. Block production (`advance_for_proposal`) and the Beacon API's block publish checks (`advance_published_parent`) resume from the same entry; production records it on a miss, a publish does not. |
| Miss | Today's path: clone the parent state and run `stf::state_transition`. A block that arrives while the worker is still running takes this path too; the late result is stored and goes unused by it. |

The code lives in `crates/blockchain/src/epoch_precompute.rs` (triggers, worker,
actor handlers) and `fork_choice::advance_to_epoch_start` /
`fork_choice::transition_block` in the state-transition crate. The upgrade to a
new fork at the boundary happens inside `process_slots`, so the precompute needs
no fork-specific code. Gloas is covered by the same key: a gloas block's
post-state never contains its own payload (the next block applies it inside
`process_block`, after `process_slots`), and the store keeps exactly one state
per root, so the entry for `(E+1, root)` is advanced from the same state an
import of a child of `root` would clone. Hits and misses, worker time and
trigger counts are exported as `lean_beacon_epoch_precompute_*`; see
[metrics](metrics.md). The worker time (`lean_beacon_epoch_precompute_seconds`)
covers the whole of the worker's part: its own advance and hash, or, when it
joined another caller's advancement of the same state, the wait for that
advancement and the hash it then runs.

## Builder containers and blinded blocks

`ethlambda_types::beacon::builder` holds builder-specs containers
(`ValidatorRegistrationV1`, `BuilderBid`, `BlindedBeaconBlock` and their signed
forms), not consensus ones: the MEV-Boost relay flow's wire types, which never
enter a state. The relay flow's are electra and fulu shapes only, which are
identical, as the consensus containers they extend are; gloas's own builder
containers sit at the end of the same file. A `BlindedBeaconBlock`'s root equals
the full block's, because a payload header's root is the root of the payload it
summarizes, and that equality is what lets a validator sign a block whose
payload it never sees. The tests decode builder-specs' own examples, vendored
unchanged under `crates/common/types/tests/fixtures/builder_specs/`.

`assemble_blinded_block` (`block_production.rs`) builds the blinded block on a
builder's bid, state root included, without a blinded state transition. The
state transition takes full payloads only, so it runs fulu's `process_block` on
a stand-in payload built from the builder's header, then patches the two
post-state fields that depend on the payload itself rather than on what
`process_block` checks of it: `latest_execution_payload_header` and
`latest_block_header.body_root`. Two details keep that sound:

- The stand-in copies the three fields `process_execution_payload` checks
  (parent hash, `prev_randao`, timestamp) from the header. Copied from the
  state, they would let any header through.
- The stand-in carries the state's expected withdrawals, so the state
  transition's own withdrawals check passes trivially. That is why the function
  checks the header's `withdrawals_root` against them itself.

It is not bid validation: beyond those, the header is trusted as given, and the
caller checks the rest of the bid first (see
[Validator endpoints](rpc.md#validator-endpoints)). `check_blinded_block`, the
`consensus` level of `broadcast_validation` for a published blinded block, runs
the proposer's signed body through the same stand-in. Both are fulu only: fulu is
the last fork with blinded blocks (gloas has none), so the `process_block` they
mirror cannot change under them. Read `assemble_blinded_block`'s doc, which
walks fulu's `process_block` step by step, before touching fulu's
`process_block`; `blinded_and_full_blocks_reach_the_same_state_root` fails on
any drift.

## One test per fixture case

The suites were once one test apiece, each looping over its own cases and
aggregating outcomes. That made every failure a failure of the whole suite: the
name in the output was the suite's, and a single bad case marked thousands of
passing ones as part of one failed test.

A fixture case is not known until the fixture tree is walked, and `#[test]`
needs its tests at compile time, so the spec binary supplies its own harness
(`harness = false`, with `libtest_mimic`) and builds its test list at run time.
Each case is then named, counted, filtered, and attributed on its own, and
`--test-threads`, `--ignored`, `--list`, and substring filters all keep working.
A filter selects a whole suite as readily as one case, since a test's name is
its runner followed by `Case::id`:

```text
operations/electra/attester_slashing/pyspec_tests/basic_double
```

So this runs one handler's suites, under the mainnet preset unless
`BEACON_SPEC_PRESET` names the other:

```bash
cargo test -p ethlambda-state-transition --test beacon_spec_tests \
  --features beacon-spec-tests -- electra/attester_slashing
```

Two things that arrangement has to be careful about:

- A case whose fork this module does not implement becomes an **ignored** test
  rather than a missing one. The harness counts and names ignored tests, which
  says more than the tally the old aggregate printed.
- A suite that matches no case at all would otherwise contribute no tests, and a
  run of nothing passes. The aggregate used to assert it had matched something;
  that check survives as one `<runner>/matched_fixture_cases` test per suite, so
  a stale runner or handler name still fails loudly.

## Status

All ten forks, phase0 through PQ (`izar`), have containers, fork upgrades, state
transitions, and epoch processing. At the pinned fixture release every case
that is not ignored passes on both presets:

| Command | Passed | Failed | Ignored | Heze passed | Heze ignored | PQ passed | PQ ignored |
|---------|--------|--------|---------|-------------|--------------|-----------|------------|
| `make test-beacon-mainnet` | 12,784 | 0 | 816 | 1,734 | 13 | 1,395 | 33 |
| `make test-beacon-minimal` | 72,653 | 0 | 2,500 | 10,595 | 209 | 7,758 | 238 |

These counts are from before PQ moved past the release: about 2,000 of its
minimal cases and 1,100 of its mainnet ones are now ignored too (see below).
They are the full target counts at `v1.7.4`, pinned by
`CONSENSUS_SPEC_TESTS_VERSION` in the `Makefile`. Mainnet includes 11,097 spec
cases, 1,072 state-transition `--lib` tests and 615 blockchain `--lib` tests.
Minimal runs the spec binary and the chain actor's light client
`data_collection` runner (`light_client_collection`, 18 cases), whose vectors
ship for minimal alone. Its heze count is lower than at `v1.7.0-beta.6`, which
still shipped `ssz_static` cases for the eth1 and deposit containers heze
removes (#6001).

Heze's 209 ignored minimal cases are 196 `fast_confirmation` cases with
`bls_setting: 2` and 13 gossip skips. Its 13 ignored mainnet cases are the
gossip skips. PQ's are the same 196 and 12 gossip skips, and 14 more unsigned
cases on minimal (8 on mainnet). Heze's `LightClient*` cases run: heze keeps gloas's light client
containers.

Minimal runs more cases because the release ships more fixtures for it, and it
runs two runners mainnet does not. `genesis`'s `initialization` and `validity`:
the release ships no mainnet `genesis` fixtures, so that whole runner is added
to minimal runs only (`tests/beacon_spec/genesis.rs`). And `fast_confirmation`,
from altair through PQ, which the release likewise ships for minimal alone,
all of them ignored (see below). Three of the `light_client` runner's four
handlers (`sync`, `update_ranking`, `data_collection`) are minimal-only too;
`single_merkle_proof` ships for both.

The gossip validation vectors this crate's `gossip.rs` runner covers come from
the same tree as every other suite. The node validates the topics in
`HANDLERS`, each under the forks `validated_forks` names; every other case is
ignored by name rather than left unmatched.

Nothing is ignored for being unimplemented in the state transition or fork
choice: `HIGHEST_IMPLEMENTED_FORK` is `ForkName::Pq`, and every case that is
not ignored runs. The ignored cases are deliberate exclusions:

- `networking/gossip_*` cases outside what the node validates: every fork's
  cases for topics it has no validator for (`IGNORED_HANDLERS`), cases from
  forks a validated topic's rules do not cover (`validated_forks`: fulu and
  later for every validated topic except the four gloas-and-later ones, and
  electra too for the four operation topics), and the vectors in
  `SKIPPED`, which assume a bad-block cache.
- Cases generated with BLS ignored (`bls_setting: 2`), whose stub signatures
  are not curve points: every `fast_confirmation` case at v1.7.4, and PQ's
  unsigned `sanity`, `operations/attestation` and `transition` cases.
  Signature checks are never switched off to run them, since a switch like
  that could easily skip checks in a production build (see
  [Cryptography](#cryptography)).
- PQ's cases, but for the `ssz_static` ones of containers that kept their
  shape: the pinned vectors are v1.7.4's and the rules v1.7.5's
  (`izar_cases_are_stale`). Until v1.7.5's vectors are out, generate them from a
  consensus-specs checkout and name the tree in `BEACON_SPEC_FIXTURES`:
  `make test reftests=true fork=izar preset=minimal` there, then
  `BEACON_SPEC_PRESET=minimal BEACON_SPEC_FIXTURES=<checkout>/reftests cargo
  test -p ethlambda-state-transition --test beacon_spec_tests --profile
  release-fast --features beacon-spec-tests -- izar`.
- Three mainnet `ssz_limit` cases of `AttestingSet` and `AttestingSetIndices`
  (`ssz_static.rs`'s `SWEPT_LIMITS`): they want one index past v1.7.4's
  `ATTESTING_SET_LIMIT` refused, and the core size sweep doubles the limit.

The Beacon API's attestation rewards refuse PQ, so PQ's `rewards` cases check
the state transition's deltas only, and that the API still refuses.

The release also changes the following rules:

- PTC thresholds use `PAYLOAD_TIMELY_THRESHOLD_DENOMINATOR` and
  `DATA_AVAILABILITY_THRESHOLD_DENOMINATOR`, both 2 (#5974). Fork choice
  requires more than `PTC_SIZE` divided by the corresponding denominator
  in matching votes.
- Attestation aggregation and sync-committee contribution production skip
  signatures whose aggregate is the point at infinity (#5906).
- Malformed KZG inputs fail column proof verification instead of surfacing
  library errors (#5904). Gloas's `DataColumn`, `KzgProofs` and
  `CellsBitList` carry `MAX_BLOB_COMMITMENTS_PER_BLOCK` limits (#5911).
- Gossip compares a message's slot against the clock's slot before computing
  its start time, so a far-future slot cannot overflow that computation
  (#5895).
- Unknown attached validator indices add no balance but still require the
  validator custody floor; only an empty attached set has no requirement
  (#5918).
- Light client data takes genesis, finalized by its own root when a chain's
  first blocks skip a whole epoch, as an update's finalized header. The zero
  checkpoint root, not a block at slot 0, is what the empty header stands for:
  in `create_light_client_update`, `validate_light_client_update`, gloas's
  `get_lc_execution_root`, and the collector, whose finalized checkpoint also
  moves on to a later epoch that names the same block.

The bid-selection preference re-check (#5916) remains a separate follow-up.
Bid gossip validation already requires matching held preferences and checks
the fee recipient and gas-limit compatibility. Selection already filters the
fee recipient when preferences are held, but that does not complete the
preference re-check.

`v1.7.3` starts EIP-8560 at the config key `ATTESTER_SLASHINGS_DISABLED_EPOCH`,
in fulu or later, instead of at `GLOAS_FORK_EPOCH` (#6072). A network that leaves
the key out never disables attester slashings. For PQ it removes two execution
requests (#6069), makes `beacon_block` gossip reject a block whose attestations or
attester slashings do not carry one signature for each attester (#6076,
`has_one_signature_per_attester`), and spells out the attestation data a proposer
may include (#6077, `rank_votes`).

`v1.7.1` adds EIP-8560 to gloas (#6043; see
[spec_deviations.md](./spec_deviations.md#eip-8560-attester-slashings-disabled)),
whose fork choice and gossip vectors run with the rule enforced, as the node
runs it, and lets a merge block build on an execution chain's genesis block
(#5952), which no vector covers.

PQ (the specification's Izar) has vectors since `v1.7.2`, which also carries
#6050's rewrite of the fork transition. Every signed `fork`, `transition`,
`sanity`, `finality` and `random` case runs; the rest of its rules are covered
by this crate's unit tests until its other runners are wired up.

## Accounting for every fork directory

`collect` identifies a fork by parsing the directory name into a `ForkName`, and
a name that does not parse is skipped. That skip is silent in a way the
`HIGHEST_IMPLEMENTED_FORK` gate is not: the cases never become tests, so they are
not counted as ignored either, and nothing in the output says they exist.

`gloas` and `heze` do not take this silent path: both directory names parse,
and their cases become ordinary tests, individually named and run under the
same deliberate exclusions. `HIGHEST_IMPLEMENTED_FORK` is `ForkName::Heze`;
the pinned `v1.7.4` fixtures match the implemented fork.
`beacon::heze_test_chain` still supplies hand-built chains with real
signatures, state roots and block hashes for the gossip, fork choice and
chain actor tests alongside those fixtures.

`UNMODELED_FORKS` is empty at the pinned release, and
`fixture_forks/every_directory_is_accounted_for` fails if the tree holds a fork
directory that is neither parseable nor listed. Although #5927 made EIP-7805
a feature fork again, this release ships no `eip7805` directory. A release
that adds it forces a decision instead of quietly widening the gap.

| Suite | Covers |
|-------|--------|
| `bls` (`cryptography-specs`) | Cryptography, fork- and preset-independent |
| `kzg` (`cryptography-specs`) | Cryptography, fork- and preset-independent |
| `ssz_static` | Every fork's containers |
| `shuffling` | Committee helpers |
| `operations`, `epoch_processing` | Every fork's operation and epoch sub-function |
| `sanity/blocks`, `sanity/slots`, `finality`, `random`, `rewards` | Whole blocks and slots, end to end |
| `fork`, `transition` | Fork upgrades, standalone and mid-chain |
| `genesis` | Genesis initialization (minimal only, see above) |
| `fork_choice` | The `Store`; see below |

### Fork choice is fixture-verified

Mainnet `fork_choice` cases pass, covering bellatrix's `on_merge_block`/
terminal-PoW validation, the `v1.7.0` proposer-boost dependent-root gate and
`get_proposer_head`'s proposer-equivocation branch, deneb's blob data
availability, fulu's column data availability, and gloas's and heze's
payload-aware suites: `get_head`, `get_parent_payload_status`, `on_block`,
`on_attestation`, `on_execution_payload_envelope`,
`on_payload_attestation_message`, `payload_data_availability`,
`payload_timeliness` and `ex_ante`.

The release still ships no phase0 `fork_choice` suite: the earliest is
altair's, built from altair-shaped states even though altair changes nothing
about fork choice itself (`Store` accepts a block from any fork this module
implements; see `fork_choice.rs`'s own module doc). Landing altair's state
transition is what let this suite start running at all.

### A note on earlier case counts

Counts reported before the runners landed were too high by roughly sevenfold.
`collect_all_handlers` walked the fork directories and then delegated to
`collect`, which walks them again, so every case was emitted once per fork
shipping that runner. The cases were always being *run*; they were counted many
times over. Both collectors now share one suite walk.

## A recurring bug: projecting when an accessor was needed

Reach for a concrete per-fork projection, such as `altair_state(state)`, only
when the return type must be that fork's own. Reach through a `BeaconState`
accessor when the fields involved are shared. The trap is that a projection
like `altair_state(state)` matches only `BeaconState::Altair`, so it compiles
cleanly, passes the fork that introduced the field, and returns
`UnsupportedForFork` for every later fork that shares the exact same field
through a different variant.

This caused five separate bugs during implementation:

- Capella's withdrawal sweep, projected to capella's own state.
- Deneb reusing that same sweep, still projected to capella's state.
- Altair's participation fields, projected to altair's state, so every later
  fork that also carries participation failed.
- Deneb's `process_attestation`, projected to deneb's state.
- `slash_validator` calling phase0's `initiate_validator_exit` at electra,
  which also left electra's EIP-7251 churn cursor unadvanced, mispricing every
  later exit processed in the same epoch.

## Deliberate simplifications

- `ssz_generic` exercises the SSZ library rather than the beacon containers, so
  it is not a gate.
- The state transition mutates in place, as the specification does, so a state
  passed to `state_transition` is left partly modified when a block turns out to
  be invalid. Callers that need the pre-state clone it first, which is what the
  fixture runners do.
- `ExecutionEngine` (`stf::mod`) stands in for a real execution client: just
  `execution_valid: bool`, read straight from a fixture's `execution.yaml`
  rather than a payload actually validated.

## What the fixture format asserts by omission

A case with a `post` state must succeed and land exactly on it. A case *without*
one must be **rejected**. The second half is what keeps the suites honest: an
implementation that accepted everything would otherwise pass every case that
ships a post-state. That rule lives in one place, `check_transition`, and every
state-comparing runner goes through it; a new runner must too, rather than
passing a case that has no `post`.

Two consequences worth knowing:

- Roughly a quarter of the phase0 `operations` cases are rejection cases, so the
  invalid path gets as much coverage as the valid one.
- The `rewards` suite is the exception to state comparison: it compares the five
  per-component delta vectors directly. That is sharper, because the components
  are summed into balances, so a sign error in one component and a compensating
  error in another would produce correct balances from incorrect deltas.

## Where the specification's Python does more than it appears to

Two places where a faithful-looking transcription is wrong, both found by the
fixtures rather than by reading:

- `get_matching_target_attestations` evaluates `get_block_root` **inside** a list
  comprehension, so it never runs when there are no attestations. That call has
  its own range assertion, which fails for the epoch a state sits at the start of.
  Hoisting it out of the loop rejects states the specification accepts.
- `get_attesting_indices` returns an unordered set, and `get_indexed_attestation`
  sorts it. A committee is a *shuffled* slice of the registry, so filtering it in
  position order yields attesters in shuffle order, which is almost never
  ascending. `is_valid_indexed_attestation` requires sorted indices, so skipping
  the sort rejects every valid attestation.

Both are cases where the Python reads as if order or evaluation point does not
matter, and both change the result.

[specs]: https://github.com/ethereum/consensus-specs
