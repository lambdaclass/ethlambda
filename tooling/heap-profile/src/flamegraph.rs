//! An in-use heap flamegraph SVG, like the node's old
//! `/debug/pprof/allocs/flamegraph`.

use std::collections::HashMap;

use anyhow::Result;
use inferno::flamegraph::{self, Options};

use crate::{dump::HeapDump, symbols::Symbolizer};

/// Folded stacks, `outer;...;inner bytes`, one line per distinct stack,
/// sorted: inferno's input.
pub fn folded(dump: &HeapDump, symbolizer: &mut Symbolizer) -> Vec<String> {
    let mut stacks: HashMap<Vec<String>, i64> = HashMap::new();
    for stack in &dump.stacks {
        let mut names = Vec::new();
        for &return_address in &stack.addrs {
            let resolved = symbolizer.resolve(return_address);
            // Frames are innermost first; a folded stack is outermost first.
            for frame in resolved.frames.iter().rev() {
                // `;` separates frames, and Rust names have it (`[u8; 32]`).
                names.push(frame.function.replace(';', ","));
            }
        }
        *stacks.entry(names).or_default() += stack.bytes.trunc() as i64;
    }
    let mut lines: Vec<String> = stacks
        .into_iter()
        .map(|(names, bytes)| format!("{} {bytes}", names.join(";")))
        .collect();
    lines.sort();
    lines
}

pub fn render(dump: &HeapDump, symbolizer: &mut Symbolizer) -> Result<Vec<u8>> {
    let lines = folded(dump, symbolizer);
    let mut options = Options::default();
    options.title = "inuse_space".to_owned();
    options.count_name = "bytes".to_owned();
    let mut svg = Vec::new();
    flamegraph::from_lines(&mut options, lines.iter().map(String::as_str), &mut svg)?;
    Ok(svg)
}
