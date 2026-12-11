//! Offline conversion of an ethlambda heap dump.
//!
//! The node's `/debug/jemalloc/heap` answers jemalloc's raw `heap_v2` dump:
//! sampled stacks of return addresses, then the process's memory map. This
//! crate reads one next to the `ethlambda` binary that produced it and writes
//! a symbolized pprof profile or a flamegraph SVG, the two outputs the node
//! used to produce in process.

pub mod dump;
pub mod flamegraph;
pub mod pprof;
pub mod symbols;
