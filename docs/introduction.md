<p align="center">
  <img src="./assets/ethlambda_banner.png" alt="ethlambda banner" width="300">
</p>

# Introduction

**ethlambda** is a minimalist, fast and modular implementation of a Beacon Chain and
Lean Chain client, written in Rust.

This book collects the design notes and operator-facing references for ethlambda.
It is split into five parts:

- **Design** describes the shape of a running node: the
  [architecture](./architecture.md) of its actors, workers and shared storage,
  and how they are wired together at startup.
- **Consensus** explains how the Lean Chain advances: the
  [slot and interval structure](./slots_and_intervals.md) that schedules every
  validator duty, the [3SF-mini](./3sf_mini.md) justification and finalization
  rules, and the [LMD-GHOST](./lmd_ghost.md) fork choice algorithm. These
  documents are implementation-agnostic; ethlambda-specific behaviour is called
  out in blockquotes.
- **Beacon Chain** covers the Ethereum Beacon Chain side: its
  [state transition](./beacon_stf.md), the [mainnet wire](./beacon_wire.md),
  and the [execution layer pairing](./beacon_engine.md).
- **Operations** documents observable surfaces of a running node:
  [Prometheus metrics](./metrics.md), [checkpoint sync](./checkpoint_sync.md),
  and the [fork choice visualization](./fork_choice_visualization.md) served
  by the API.
- **Development** collects notes for contributors: the
  [development guide](./development.md) (code layout, `make` workflow, coding
  conventions, test layout and dependency rules), and the
  [spec deviations](./spec_deviations.md) where ethlambda departs from leanSpec (Lean
  Chain) or consensus-specs (Beacon Chain).

For build and contribution instructions, see the
[`README`](https://github.com/lambdaclass/ethlambda/blob/main/README.md) and
[`CONTRIBUTING.md`](https://github.com/lambdaclass/ethlambda/blob/main/CONTRIBUTING.md)
in the repository.

## Visual references

Two standalone HTML infographics ship alongside this book and are copied verbatim
into the rendered output:

- [3SF-mini infographic](./infographics/3sf-mini-infographic.html)
- [ethlambda architecture infographic](./infographics/ethlambda_architecture.html)

## Community

- **Telegram**: [ethlambda group](https://t.me/ethlambda), where we post daily updates; drop by to ask questions or chat about anything Lean-related.
- **X (Twitter)**: [@ethlambda_lean](https://twitter.com/ethlambda_lean) for occasional updates.
- **Weekly community call**: every Friday, streamed live on [@class_lambda](https://x.com/class_lambda); the call link is posted on Telegram beforehand.
- **Ecosystem coordination**: the [PQ Interop calls](https://github.com/ethereum/pm/issues?q=is%3Aissue+%22PQ+Interop%22+in%3Atitle) on `ethereum/pm` cover cross-client Lean Ethereum work and related updates; the meeting links are posted on each issue.

## Related projects

On the Lean Chain, ethlambda is one of several clients under active development.
For comparison and cross-client testing:

- [zeam](https://github.com/blockblaz/zeam) (Zig)
- [ream](https://github.com/ReamLabs/ream) (Rust)
- [qlean](https://github.com/qdrvm/qlean-mini) (C++)
- [grandine](https://github.com/grandinetech/lean/tree/main/lean_client) (Rust)
- [gean](https://github.com/geanlabs/gean) (Go)
- [Lantern](https://github.com/Pier-Two/lantern) (C)

They share the [leanSpec](https://github.com/leanEthereum/leanSpec) Python reference
specification, whose fixtures the spec tests run, and multi-client devnets are run with
[lean-quickstart](https://github.com/blockblaz/lean-quickstart).
