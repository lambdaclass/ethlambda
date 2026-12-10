use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use heap_profile::{dump::HeapDump, flamegraph, pprof, symbols::Symbolizer};

/// Turn a heap dump from ethlambda's `/debug/jemalloc/heap` into a pprof
/// profile or a flamegraph, symbolized against the binary that produced it.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// A gzipped pprof profile (`go tool pprof`, pprof.me, Speedscope).
    Pprof(Args),
    /// A flamegraph SVG of the in-use heap.
    Flamegraph(Args),
}

#[derive(clap::Args)]
struct Args {
    /// The dump: the body of `GET /debug/jemalloc/heap`.
    dump: PathBuf,

    /// The `ethlambda` binary that produced the dump: the same build, e.g.
    /// copied out of the same image (`/usr/local/bin/ethlambda`).
    #[arg(long)]
    binary: PathBuf,

    /// The binary's path as the dump's memory map lists it, when its file
    /// name differs from `--binary`'s.
    #[arg(long)]
    mapped_as: Option<String>,

    /// Where to write the output.
    #[arg(short, long)]
    output: PathBuf,
}

type Render = fn(&HeapDump, &mut Symbolizer) -> Result<Vec<u8>>;

fn main() -> Result<()> {
    let (args, render): (Args, Render) = match Cli::parse().command {
        Command::Pprof(args) => (args, |dump, symbolizer| {
            Ok(pprof::encode(&pprof::build(dump, symbolizer)))
        }),
        Command::Flamegraph(args) => (args, flamegraph::render),
    };

    let bytes =
        std::fs::read(&args.dump).with_context(|| format!("reading {}", args.dump.display()))?;
    let dump = HeapDump::parse(&bytes)?;
    let mut symbolizer = Symbolizer::new(&dump.maps, &args.binary, args.mapped_as.as_deref())?;
    let output = render(&dump, &mut symbolizer)?;
    std::fs::write(&args.output, output)
        .with_context(|| format!("writing {}", args.output.display()))?;
    eprintln!(
        "{} stacks written to {}",
        dump.stacks.len(),
        args.output.display()
    );
    Ok(())
}
