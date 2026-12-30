//! The validator client at the PQ fork (consensus-specs `specs/izar`): what a
//! validator signs with leanXMSS and reveals with leanVRF, and nothing it
//! signs with BLS.
//!
//! At PQ a validator signs each block, `SingleAttestation`, payload
//! timeliness vote, proposer preference and self-built payload envelope with
//! its leanXMSS key, at a leaf it never signed at before, and reveals RANDAO
//! with its VRF proof for the slot. There is no aggregation, no sync
//! committee and no BLS voluntary exit: those duties do not exist there.
//!
//! - [`erc8517`] and [`keystore`]: the account seed an ERC-8519 keystore
//!   holds, and the two seeds it expands into.
//! - [`key_files`]: eth2-val-tools' `pq-keys` output, whose caches load the
//!   trees without building them.
//! - [`level_caches`]: the cache files ERC-8519 puts beside a keystore, for
//!   keys over every leaf and slot.
//! - [`remote_caches`]: ethereum-package's precomputed caches by account
//!   (`--xmss-cache-url`, `--vrf-state-url`), for key files that hold none.
//! - [`leaf_counter`]: the rules that keep a leaf from signing twice.
//! - [`keys`]: the keys, loaded and checked against their public keys, and
//!   the leaves they sign at, taken in the slashing-protection record.
//! - [`duties`]: what the keys do, slot by slot.

pub mod duties;
pub mod erc8517;
pub mod key_files;
pub mod keys;
pub mod keystore;
pub mod leaf_counter;
pub mod level_caches;
pub mod remote_caches;
#[cfg(any(test, feature = "test-utils"))]
pub mod test_keys;

pub use duties::BidPolicy;
pub use keys::{LoadOptions, PqKey, PqKeyStore, ReservedLeaf, reserve_leaves};
