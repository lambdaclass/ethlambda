use anyhow::Result;
use clap::{Parser, Subcommand};

use ethlambda_rpc_bench::{bench, compare, harvest, parity, sse};

/// Open-loop Beacon API, event-stream and parity benchmark for ethlambda.
#[derive(Parser)]
#[command(name = "ethlambda-rpc-bench", version)]
struct Cli {
    /// Runtime worker threads for the load generator. Keep it small when the node runs
    /// on the same machine, so the generator does not steal the node's cores.
    #[arg(long, global = true, default_value_t = 4)]
    threads: usize,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Build a validated workload from a synced node.
    Harvest(harvest::HarvestArgs),
    /// Replay a workload open-loop: `sweep`, `cold` or `mix`.
    Bench(Box<bench::BenchArgs>),
    /// Measure event-stream fan-out and head-of-line blocking.
    Sse(Box<sse::SseArgs>),
    /// Check answers against saved fingerprints or another node.
    Parity(parity::ParityArgs),
    /// Compare two reports side by side.
    Compare(compare::CompareArgs),
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(cli.threads.max(1))
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        match cli.command {
            Command::Harvest(args) => harvest::run(args).await.map(|_| ()),
            Command::Bench(args) => bench::run(*args).await.map(|_| ()),
            Command::Sse(args) => sse::run(*args).await.map(|_| ()),
            Command::Parity(args) => parity::run(args).await.map(|_| ()),
            Command::Compare(args) => compare::run(args).map(|_| ()),
        }
    })
}
