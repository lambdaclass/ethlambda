pub mod aggregator;
pub mod attestation;
pub mod beacon;
pub mod block;
pub mod chain_config;
pub mod checkpoint;
pub mod constants;
pub mod enr;
pub mod genesis;
pub mod ip;
pub mod primitives;
pub mod state;
pub mod text;
pub mod time;

/// Display helper for truncated root hashes (8 hex chars)
pub struct ShortRoot<'a>(pub &'a [u8]);

impl std::fmt::Display for ShortRoot<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in self.0.iter().take(4) {
            write!(f, "{:02x}", byte)?;
        }
        Ok(())
    }
}
