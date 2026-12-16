# Soundness roadmap

## Milestones

| Milestone | Scope | Status | Evidence |
|---|---|---|---|
| Foundation | `soundness/` workspace, invariant registry (with each invariant's chain: Beacon, Lean or Shared), drift guard, `unsafe` baseline, lockfile parity, planted-bug runner, `verify.sh` | done | `CHANGELOG.md` (`a4b68e21`) |
| S0 — Bounded Beacon API resource use | `API-001`, `API-002`, `API-003`, `API-004`, `LC-003` | enforced | `CHANGELOG.md` (`a4b68e21`) |
| S2 — Light client and rewards correctness | `LC-001`, `LC-002`, `REW-001` | enforced | `CHANGELOG.md` (`a4b68e21`) |

### S0 — Bounded Beacon API resource use

- Bound the light client updates range to 128 consecutive periods, with its
  end computed without overflow (`API-001`).
- Keep a reward request's validator filter from widening to the whole
  registry when it names nothing the state holds (`API-002`).
- Tie a response body's memory permit to the allocation its chunks share, so
  a chunk the connection retains keeps it held (`API-003`).
- Bound the response caches by bytes and entries, and the shared flights by
  followers per key and in total, under one deadline per request (`API-004`).
- Serve a repeated latest light client update from kept bytes, with no
  storage read, hashing or encoding (`LC-003`).

### S2 — Light client and rewards correctness

- Check every light client branch against its fork's generalized index and
  normalization padding, Altair through Gloas (`LC-001`).
- Hold `is_better_update` to the specification's precedence and tiebreakers
  as a strict weak ordering (`LC-002`).
- Check block, attestation and sync committee reward accounting against
  independent per-component calculations in every fork (`REW-001`).

An invariant moves from planned to enforced once its tests exist and pass by
exact name and each of its planted patches is killed (see `README.md`,
"Adding an invariant").

## Invariant registry

Synced with `invariants.toml`; `soundness-registry check-roadmap` fails when
an id, milestone, chain or status here differs from the registry. Chain says
whose code an invariant holds for: Beacon (`ethlambda beacon`, the Beacon
Chain), Lean (`ethlambda node`, Lean consensus) or Shared (code both run, or a
rule each chain's own path enforces).

| Id | Milestone | Chain | Status | Invariant |
|---|---|---|---|---|
| `API-001` | S0 | Beacon | enforced | A light client updates range is bounded and overflow-safe |
| `API-002` | S0 | Beacon | enforced | A reward validator filter never widens to the whole registry |
| `API-003` | S0 | Beacon | enforced | A response body holds its memory permit until its last chunk is dropped |
| `API-004` | S0 | Beacon | enforced | The response caches and shared flights stay within their bounds |
| `LC-003` | S0 | Beacon | enforced | A warm latest light client read does no storage, hashing or encoding |
| `LC-001` | S2 | Beacon | enforced | Light client branches commit to their fork's generalized indices |
| `LC-002` | S2 | Beacon | enforced | Light client update ranking is a strict weak ordering |
| `REW-001` | S2 | Beacon | enforced | Reward accounting matches independent per-component calculations |
