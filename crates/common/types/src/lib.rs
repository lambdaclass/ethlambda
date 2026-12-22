pub mod aggregator;
pub mod attestation;
pub mod beacon;
pub mod block;
pub mod chain_config;
pub mod checkpoint;
pub mod constants;
pub mod enr;
pub mod genesis;
pub mod primitives;
pub mod state;
pub mod text;
pub mod time;

/// Display helper for truncated root hashes: the first and last two bytes, as
/// `0xb64e..197e`. The logging console shortens a whole root it is given to
/// the same shape.
pub struct ShortRoot<'a>(pub &'a [u8; 32]);

impl std::fmt::Display for ShortRoot<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [first, second, .., third, last] = self.0;
        write!(f, "0x{first:02x}{second:02x}..{third:02x}{last:02x}")
    }
}

#[cfg(test)]
mod tests {
    use super::ShortRoot;

    #[test]
    fn short_roots_keep_both_ends() {
        let mut root = [0x5a; 32];
        root[..2].copy_from_slice(&[0xb6, 0x4e]);
        root[30..].copy_from_slice(&[0x09, 0x7e]);
        assert_eq!(ShortRoot(&root).to_string(), "0xb64e..097e");
        assert_eq!(ShortRoot(&[0; 32]).to_string(), "0x0000..0000");
    }
}
