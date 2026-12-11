use std::{ffi::OsString, path::PathBuf};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use heap_profile::{
    dump::HeapDump,
    flamegraph, pprof,
    symbols::{Symbolizer, parse_build_id},
};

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
    mapped_as: Option<OsString>,

    /// The node's build ID: the `X-Ethlambda-Build-Id` header of the dump's
    /// response, in hex. The binary's own GNU build ID must equal it, and is
    /// then written into the pprof profile. Without it, only the binary's
    /// segment layout is checked against the dump, which another build with
    /// the same layout would pass.
    #[arg(long, value_parser = build_id)]
    build_id: Option<BuildId>,

    /// Where to write the output.
    #[arg(short, long)]
    output: PathBuf,
}

#[derive(Clone)]
struct BuildId(Vec<u8>);

fn build_id(text: &str) -> Result<BuildId> {
    parse_build_id(text).map(BuildId)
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
    let mut symbolizer = Symbolizer::new(
        &dump.maps,
        &args.binary,
        args.mapped_as.as_deref(),
        args.build_id.as_ref().map(|BuildId(id)| id.as_slice()),
    )?;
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
