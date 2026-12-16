//! Open-loop Beacon API, event-stream and parity load generator for ethlambda.
//!
//! - [`harvest`] builds a validated, deterministic workload from a synced node;
//! - [`bench`] replays it open-loop over HTTP/1.1 or `h2c` HTTP/2, as a per-target rate
//!   sweep, a cold-cache run or a frozen production mix, while watching the consensus
//!   and execution clients' metrics ([`cl_metrics`]);
//! - [`sse`] measures event-stream fan-out and head-of-line blocking;
//! - [`parity`] checks answers against saved fingerprints or another node;
//! - [`compare`] puts two reports side by side.

pub mod beacon;
pub mod bench;
pub mod cl_metrics;
pub mod cli;
pub mod compare;
pub mod harvest;
pub mod light_client;
pub mod parity;
pub mod prng;
pub mod report;
pub mod rewards;
pub mod schedule;
pub mod sse;
pub mod stats;
pub mod transport;
pub mod workload;
