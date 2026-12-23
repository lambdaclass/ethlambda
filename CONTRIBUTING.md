# Contributing to ethlambda

Thanks for your interest in contributing to ethlambda — a minimalist Beacon Chain and Lean Chain client for Ethereum, written in Rust.

Before diving in, we recommend reading [our introductory blog post](https://blog.lambdaclass.com/introducing-ethlambda-a-lean-consensus-client-for-ethereums-next-era/) to understand the project's goals and philosophy.

## Philosophy

ethlambda follows the [LambdaClass work ethos](https://blog.lambdaclass.com/lambdas-engineering-philosophy/): simplicity is not the opposite of capability, but its foundation. Every contribution should uphold this.

- **Lines of code matter.** We track LoC. ethlambda targets staying under a strict limit. If you can remove lines without losing clarity, do it.
- **Vertical integration.** Flat structure, self-explanatory crates. If you can't explain a module in one sentence, it's doing too much.
- **Traits are a last resort.** Reach for concrete types first. Only introduce a trait when you have a proven need for polymorphism.
- **Macros are frowned upon.** They save lines at the cost of debuggability. Avoid them unless there's a very strong justification.
- **Concurrency is contained.** We use the [spawned](https://github.com/lambdaclass/spawned) actor model. Don't spread concurrency throughout the codebase — keep it at the boundaries.
- **No historical baggage.** Lean Consensus is a clean slate. Don't add backward compatibility for deprecated features.

## Project Structure

The workspace has 17 crates:

```
bin/ethlambda/                  # Entry point, CLI, orchestration
crates/
  blockchain/                   # Chain actor: block/attestation processing, Lean validator duties
  ├─ fork_choice/               # LMD GHOST implementation (3SF-mini)
  └─ state_transition/          # Lean STF, plus the Beacon Chain STF under src/beacon/
  common/
  ├─ types/                     # Core Lean and Beacon Chain types
  ├─ crypto/                    # XMSS sign/verify + aggregation (leanVM wrapper), BLS wrapper
  ├─ ssz-tree/                  # Persistent Merkle tree behind the beacon registry and balances
  ├─ metrics/                   # Prometheus re-exports, TimingGuard
  ├─ telemetry/                 # ClickHouse block_events rows (opt-in)
  └─ test-fixtures/             # Spec-fixture loading
  execution/
  └─ ethrex/                    # Embedded ethrex execution client (include-ethrex feature)
  net/
  ├─ api/                       # Actor protocols between the chain actor and P2P
  ├─ engine/                    # Engine API client: JSON-RPC, or in-process ethrex
  ├─ p2p/                       # libp2p: gossipsub + req/resp, discv5
  └─ rpc/                       # HTTP API server + metrics server
  storage/                      # Storage API (RocksDB and in-memory backends)
  validator/                    # Beacon Chain validator client (`ethlambda validator`)
```

For a file-level map, the build and test workflow, and the codebase's idioms, see the
[Development Guide](docs/development.md).

## Getting Started

### Prerequisites

- [Rust](https://www.rust-lang.org/tools/install) via `rustup`: `rust-toolchain.toml` pins the exact Rust version, which `rustup` selects automatically
- [Docker](https://docs.docker.com/get-docker/) (for local devnets)
- [Git](https://git-scm.com/)

### Setup

```bash
git clone https://github.com/lambdaclass/ethlambda.git
cd ethlambda
make lint   # clippy with -D warnings over several feature sets, plus repository checks
make test   # downloads test fixtures on first run
```

## How to Submit a Pull Request

1. **Fork** the repository and create your branch from `main`.
2. Make your changes, following the code style and philosophy guidelines.
3. **Run the checks locally** to ensure nothing is broken: `make fmt`, `make lint` and `make test`.
   For Beacon Chain changes, also run `make test-beacon` (spec tests for both presets; downloads
   its fixtures).
4. **Update the docs.** If your change alters behavior, update the relevant page under `docs/` in
   the same PR.
5. **Open a pull request** with a clear, concise title that describes the change, and link related issues.
6. Keep PRs small and focused — one logical change per PR.

### Commit Signature Verification

All commits must have a verified signature.

- Sign your commits using **GPG or SSH** so that GitHub marks them as "Verified".
- Unsigned or unverified commits may be rejected during review.
- For instructions, see [GitHub: Signing commits](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits).

### Code Style

- **Formatting:** `make fmt` — no exceptions.
- **Linting:** `make lint` must pass with no warnings.
- **Naming:** Descriptive, concise. Follow Rust API guidelines.
- **Comments:** Explain *why*, not *what*. Code should be self-explanatory.
- **Error handling:** Use `Result` and `thiserror`. Avoid `.unwrap()` outside tests.
- **Dependencies:** Adding a new crate requires justification in the PR description.
  Resolve version bumps with `make update` (optionally `UPDATE_ARGS="-p <crate>"`): it runs
  the resolver under a 14-day publish-age cooldown (`.cargo/config.toml`) that excludes
  freshly published crate versions as a supply-chain precaution. Then run `make cooldown-check`,
  the same lockfile check CI runs. A plain `cargo update` or `cargo add` on stable bypasses the
  cooldown; `make lint`/`make test` and CI build `--locked` so an unresolved manifest change
  fails loudly instead of silently re-resolving. Git dependencies have no publish age and are
  not covered.

### Review Process

- All PRs require review and approval by at least one maintainer.
- You may be asked to make changes before merging.
- Automated CI checks (formatting, lint, tests and the dependency cooldown) must pass before merge.


## Getting Started: Good First Issues

If you're new to ethlambda, the best way to get involved is by tackling a "good first issue":

👉 [Good First Issues on GitHub](https://github.com/lambdaclass/ethlambda/issues?q=state%3Aopen+label%3A%22good+first+issue%22)

If there are no open good first issues, browse other issues or ask in the Telegram group for guidance.

### Contributions Related to Spelling and Grammar

We do not accept PRs from first-time contributors that only address spelling or grammatical errors. For your initial contribution, please focus on meaningful improvements, bug fixes, or new features.

### Areas Where Help Is Welcome

- **Testing:** Edge cases in state transitions, fork choice scenarios.
- **Metrics:** Expanding Prometheus metrics coverage per leanMetrics spec.
- **Documentation:** Architecture docs, inline documentation, examples.
- **Performance:** Profiling and optimizing for 4-second slot times.
- **Networking:** libp2p gossipsub tuning, req-resp improvements.

## Issue Reporting

Use GitHub Issues to report bugs or request features. Please include:

- Steps to reproduce (minimal sequence to trigger the issue).
- Expected behavior.
- Actual behavior.
- Environment: OS, Rust version, ethlambda commit/branch.
- Relevant logs, Prometheus metrics, or stack traces.

## Running a Local Devnet

ethlambda supports spinning up a local multi-client devnet via [lean-quickstart](https://github.com/blockblaz/lean-quickstart). This is the fastest way to test your changes in a realistic environment.

## Security

If you discover a security vulnerability, **do not open a public issue**. Instead, email [security@lambdaclass.com](mailto:security@lambdaclass.com). For more details, refer to our [Security Policy](.github/SECURITY.md).

## Communication

- **Telegram**: [ethlambda group](https://t.me/ethlambda), where we post daily updates; drop by to ask questions or chat about anything Lean-related.
- **X (Twitter)**: [@ethlambda_lean](https://twitter.com/ethlambda_lean) for occasional updates.
- **Weekly community call**: every Friday, streamed live on [@class_lambda](https://x.com/class_lambda); the call link is posted on Telegram beforehand.
- **GitHub Issues**: bugs, feature requests, and technical discussion.
- **Ecosystem coordination**: the [PQ Interop calls](https://github.com/ethereum/pm/issues?q=is%3Aissue+%22PQ+Interop%22+in%3Atitle) on `ethereum/pm` cover cross-client Lean Ethereum work and related updates; the meeting links are posted on each issue.

## License

By contributing, you agree that your contributions will be dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), like the rest of ethlambda.

---

We appreciate your help in making ethlambda better!
