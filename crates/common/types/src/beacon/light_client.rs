//! The light client sync protocol's containers, altair through gloas.
//!
//! Transcribed from each fork's `light-client/sync-protocol.md`. A light client
//! follows the chain from headers alone: a [`LightClientBootstrap`] starts it
//! at a trusted block, and each [`LightClientUpdate`] carries a header a sync
//! committee signed, with merkle branches proving the next committee and the
//! finalized header out of that header's state.
//!
//! # Schemas
//!
//! Only five of the seven forks change a container's shape, so there is one
//! module per *schema*, named after the fork that introduced it: [`altair`]
//! also serves bellatrix, [`electra`] also serves fulu ([`schema`] is that
//! mapping). What differs between them:
//!
//! | Schema | Header | finality | current / next committee | execution |
//! |---|---|---|---|---|
//! | altair | beacon header only | 105 (6) | 54 / 55 (5) | |
//! | capella | + capella payload header | 105 (6) | 54 / 55 (5) | 25 (4) |
//! | deneb | + deneb payload header | 105 (6) | 54 / 55 (5) | 25 (4) |
//! | electra | deneb's | 169 (7) | 86 / 87 (6) | 25 (4) |
//! | gloas | + execution block hash | 735 (9) | 2945 / 2946 (11) | 2856 (11) |
//!
//! The numbers are generalized indices, with the length of a branch proving
//! one in parentheses. Every branch is a vector of exactly that length, so a
//! short one does not decode.
//!
//! # The fork enums
//!
//! The enums at this module's root ([`LightClientUpdate`] and the other four)
//! hold one of those containers together with the fork it came from. Neither
//! encoding writes the fork: SSZ has no union selector here and the Beacon API
//! carries the fork beside the object, so decoding takes it as an argument.
//!
//! An update's fork is its *attested* block's. A finalized block from an
//! earlier fork is brought forward to that schema.

use libssz::{SszDecode, SszEncode as _};
use libssz_types::SszVector;

use crate::beacon::containers::altair::{SyncAggregate, SyncCommittee};
use crate::beacon::containers::shared::BeaconBlockHeader;
use crate::beacon::error::{Error, Result};
use crate::beacon::fork::ForkName;
use crate::beacon::lean_fork_unreachable;
use crate::beacon::primitives::{Bytes32, ForkDigest, HashTreeRoot as _, Root, Slot};

/// A node's position in a merkle tree: the root is 1, and node `n`'s children
/// are `2n` and `2n + 1`.
pub type GeneralizedIndex = u64;

/// `get_generalized_index(BeaconState, "finalized_checkpoint", "root")`, altair
/// through deneb.
pub const FINALIZED_ROOT_GINDEX: GeneralizedIndex = 105;
/// `get_generalized_index(BeaconState, "current_sync_committee")`, altair
/// through deneb.
pub const CURRENT_SYNC_COMMITTEE_GINDEX: GeneralizedIndex = 54;
/// `get_generalized_index(BeaconState, "next_sync_committee")`, altair through
/// deneb.
pub const NEXT_SYNC_COMMITTEE_GINDEX: GeneralizedIndex = 55;

/// [`FINALIZED_ROOT_GINDEX`] in electra and fulu, whose state outgrew 32 fields.
pub const FINALIZED_ROOT_GINDEX_ELECTRA: GeneralizedIndex = 169;
/// [`CURRENT_SYNC_COMMITTEE_GINDEX`] in electra and fulu.
pub const CURRENT_SYNC_COMMITTEE_GINDEX_ELECTRA: GeneralizedIndex = 86;
/// [`NEXT_SYNC_COMMITTEE_GINDEX`] in electra and fulu.
pub const NEXT_SYNC_COMMITTEE_GINDEX_ELECTRA: GeneralizedIndex = 87;

/// [`FINALIZED_ROOT_GINDEX`] in gloas, whose state is a progressive container.
pub const FINALIZED_ROOT_GINDEX_GLOAS: GeneralizedIndex = 735;
/// [`CURRENT_SYNC_COMMITTEE_GINDEX`] in gloas.
pub const CURRENT_SYNC_COMMITTEE_GINDEX_GLOAS: GeneralizedIndex = 2945;
/// [`NEXT_SYNC_COMMITTEE_GINDEX`] in gloas.
pub const NEXT_SYNC_COMMITTEE_GINDEX_GLOAS: GeneralizedIndex = 2946;

/// `get_generalized_index(BeaconBlockBody, "execution_payload")`, capella
/// through fulu.
pub const EXECUTION_PAYLOAD_GINDEX: GeneralizedIndex = 25;
/// `get_generalized_index(capella.BeaconBlockBody, "execution_payload",
/// "block_hash")`: what a capella header proves once upgraded to gloas.
pub const EXECUTION_BLOCK_HASH_GINDEX: GeneralizedIndex = 412;
/// [`EXECUTION_BLOCK_HASH_GINDEX`] for a deneb, electra or fulu header, whose
/// payload header outgrew 16 fields.
pub const EXECUTION_BLOCK_HASH_GINDEX_DENEB: GeneralizedIndex = 812;
/// `get_generalized_index(BeaconBlockBody, "signed_execution_payload_bid",
/// "message", "parent_block_hash")`, gloas.
pub const EXECUTION_BLOCK_HASH_GINDEX_GLOAS: GeneralizedIndex = 2856;

/// The specification's `floorlog2`: how many levels below the root `gindex`
/// sits, which is the length of a branch proving it.
///
/// # Panics
///
/// If `gindex` is zero, which names no node.
pub const fn floorlog2(gindex: GeneralizedIndex) -> usize {
    gindex.ilog2() as usize
}

/// A merkle branch of exactly `DEPTH` nodes, the leaf's sibling first.
pub type MerkleBranch<const DEPTH: usize> = SszVector<Bytes32, DEPTH>;

/// The all-zero branch, the specification's `FinalityBranch()` and friends:
/// how an update says it proves nothing.
pub fn zero_branch<const DEPTH: usize>() -> MerkleBranch<DEPTH> {
    vec![Bytes32::ZERO; DEPTH]
        .try_into()
        .expect("built at exactly DEPTH nodes")
}

/// The fork whose schema `fork`'s light client data uses, which names the
/// module here it is defined in.
///
/// # Panics
///
/// On [`ForkName::Pq`], whose state has no sync committee and so no light
/// client data (a caller checks [`has_light_client_data`] first), and on
/// [`ForkName::Lean`].
pub fn schema(fork: ForkName) -> ForkName {
    match fork {
        // Phase0 has no light client data of its own. Its blocks, which an
        // altair update can finalize, take altair's header.
        ForkName::Phase0 | ForkName::Altair | ForkName::Bellatrix => ForkName::Altair,
        ForkName::Capella => ForkName::Capella,
        ForkName::Deneb => ForkName::Deneb,
        ForkName::Electra | ForkName::Fulu => ForkName::Electra,
        // Heze keeps gloas's containers (see the `Heze` variants).
        ForkName::Gloas | ForkName::Heze => ForkName::Gloas,
        ForkName::Pq => unreachable!("light_client::schema: PQ has no light client data"),
        ForkName::Lean => lean_fork_unreachable("light_client::schema"),
    }
}

/// Whether `fork` has light client data: every fork from altair on but PQ,
/// whose state has no sync committee for a light client to follow.
pub fn has_light_client_data(fork: ForkName) -> bool {
    fork >= ForkName::Altair && fork != ForkName::Pq && fork != ForkName::Lean
}

/// A [`SyncCommittee`]'s encoding, measured and not kept. It is nothing but
/// public keys, which are any 48 bytes until somebody verifies with them, so
/// every run of its length decodes as one.
struct MeasuredSyncCommittee;

impl SszDecode for MeasuredSyncCommittee {
    fn is_fixed_size() -> bool {
        true
    }

    fn fixed_size() -> usize {
        <SyncCommittee as SszDecode>::fixed_size()
    }

    fn from_ssz_bytes(bytes: &[u8]) -> std::result::Result<Self, libssz::DecodeError> {
        let expected = Self::fixed_size();
        if bytes.len() == expected {
            Ok(Self)
        } else {
            Err(libssz::DecodeError::InvalidFixedLength {
                expected,
                got: bytes.len(),
            })
        }
    }
}

/// Defines one schema's containers other than its header, which is the
/// `LightClientHeader` in scope: field order is the specification's, and only
/// the header and the three branch lengths vary.
macro_rules! light_client_containers {
    (
        finalized_root: $finalized_root:expr,
        current_sync_committee: $current_sync_committee:expr,
        next_sync_committee: $next_sync_committee:expr $(,)?
    ) => {
        /// A branch proving `current_sync_committee` within `BeaconState`.
        pub type CurrentSyncCommitteeBranch = MerkleBranch<{ floorlog2($current_sync_committee) }>;
        /// A branch proving `next_sync_committee` within `BeaconState`.
        pub type NextSyncCommitteeBranch = MerkleBranch<{ floorlog2($next_sync_committee) }>;
        /// A branch proving `finalized_checkpoint.root` within `BeaconState`.
        pub type FinalityBranch = MerkleBranch<{ floorlog2($finalized_root) }>;

        /// What a light client starts from: a header it was told to trust, and
        /// the sync committee of that header's state.
        #[derive(
            Debug,
            Clone,
            PartialEq,
            Eq,
            serde::Serialize,
            serde::Deserialize,
            SszEncode,
            SszDecode,
            HashTreeRoot,
        )]
        pub struct LightClientBootstrap {
            /// The header matching the requested beacon block root.
            pub header: LightClientHeader,
            /// The current sync committee of `header.beacon.state_root`.
            pub current_sync_committee: SyncCommittee,
            #[serde(with = "crate::beacon::serde_helpers::seq")]
            pub current_sync_committee_branch: CurrentSyncCommitteeBranch,
        }

        /// A signed header, with the next sync committee and the finalized
        /// header its state commits to, either of which may be absent: an
        /// empty value under an all-zero branch.
        #[derive(
            Debug,
            Clone,
            PartialEq,
            Eq,
            serde::Serialize,
            serde::Deserialize,
            SszEncode,
            SszDecode,
            HashTreeRoot,
        )]
        pub struct LightClientUpdate {
            /// The header the sync committee attested to.
            pub attested_header: LightClientHeader,
            /// The next sync committee of `attested_header.beacon.state_root`.
            pub next_sync_committee: SyncCommittee,
            #[serde(with = "crate::beacon::serde_helpers::seq")]
            pub next_sync_committee_branch: NextSyncCommitteeBranch,
            /// The finalized header of `attested_header.beacon.state_root`.
            pub finalized_header: LightClientHeader,
            #[serde(with = "crate::beacon::serde_helpers::seq")]
            pub finality_branch: FinalityBranch,
            pub sync_aggregate: SyncAggregate,
            /// The slot the aggregate was created at (untrusted).
            #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
            pub signature_slot: Slot,
        }

        /// [`LightClientUpdate`] with its sync committee only measured, which
        /// decodes from exactly the bytes that one does. Never built but to
        /// find out whether it can be.
        #[derive(SszDecode)]
        #[allow(dead_code)]
        pub(super) struct LightClientUpdateShape {
            attested_header: LightClientHeader,
            next_sync_committee: super::MeasuredSyncCommittee,
            next_sync_committee_branch: NextSyncCommitteeBranch,
            finalized_header: LightClientHeader,
            finality_branch: FinalityBranch,
            sync_aggregate: SyncAggregate,
            signature_slot: Slot,
        }

        /// A [`LightClientUpdate`] without the sync committee half.
        #[derive(
            Debug,
            Clone,
            PartialEq,
            Eq,
            serde::Serialize,
            serde::Deserialize,
            SszEncode,
            SszDecode,
            HashTreeRoot,
        )]
        pub struct LightClientFinalityUpdate {
            pub attested_header: LightClientHeader,
            pub finalized_header: LightClientHeader,
            #[serde(with = "crate::beacon::serde_helpers::seq")]
            pub finality_branch: FinalityBranch,
            pub sync_aggregate: SyncAggregate,
            #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
            pub signature_slot: Slot,
        }

        /// A [`LightClientUpdate`] reduced to the header and who signed it.
        #[derive(
            Debug,
            Clone,
            PartialEq,
            Eq,
            serde::Serialize,
            serde::Deserialize,
            SszEncode,
            SszDecode,
            HashTreeRoot,
        )]
        pub struct LightClientOptimisticUpdate {
            pub attested_header: LightClientHeader,
            pub sync_aggregate: SyncAggregate,
            #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
            pub signature_slot: Slot,
        }

        impl From<&LightClientUpdate> for LightClientFinalityUpdate {
            fn from(update: &LightClientUpdate) -> Self {
                Self {
                    attested_header: update.attested_header.clone(),
                    finalized_header: update.finalized_header.clone(),
                    finality_branch: update.finality_branch.clone(),
                    sync_aggregate: update.sync_aggregate.clone(),
                    signature_slot: update.signature_slot,
                }
            }
        }

        impl From<&LightClientUpdate> for LightClientOptimisticUpdate {
            fn from(update: &LightClientUpdate) -> Self {
                Self {
                    attested_header: update.attested_header.clone(),
                    sync_aggregate: update.sync_aggregate.clone(),
                    signature_slot: update.signature_slot,
                }
            }
        }
    };
}

// The schema modules name each import rather than taking `super::*`: a glob
// brings in this file's one-argument `Result`, which is then what the SSZ
// derives' own `Result` resolves to.

/// Altair's containers, which bellatrix keeps.
pub mod altair {
    use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};

    use super::{
        BeaconBlockHeader, CURRENT_SYNC_COMMITTEE_GINDEX, FINALIZED_ROOT_GINDEX, MerkleBranch,
        NEXT_SYNC_COMMITTEE_GINDEX, Slot, SyncAggregate, SyncCommittee, floorlog2,
    };

    #[derive(
        Debug,
        Clone,
        PartialEq,
        Eq,
        serde::Serialize,
        serde::Deserialize,
        SszEncode,
        SszDecode,
        HashTreeRoot,
    )]
    pub struct LightClientHeader {
        pub beacon: BeaconBlockHeader,
    }

    impl LightClientHeader {
        /// The specification's `LightClientHeader.empty()`.
        pub fn empty() -> Self {
            Self {
                beacon: BeaconBlockHeader::default(),
            }
        }
    }

    light_client_containers! {
        finalized_root: FINALIZED_ROOT_GINDEX,
        current_sync_committee: CURRENT_SYNC_COMMITTEE_GINDEX,
        next_sync_committee: NEXT_SYNC_COMMITTEE_GINDEX,
    }
}

/// Capella's containers: the header gains the execution payload's header and
/// the branch proving it within the block body.
pub mod capella {
    use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};

    use super::{
        BeaconBlockHeader, CURRENT_SYNC_COMMITTEE_GINDEX, EXECUTION_PAYLOAD_GINDEX,
        FINALIZED_ROOT_GINDEX, MerkleBranch, NEXT_SYNC_COMMITTEE_GINDEX, Slot, SyncAggregate,
        SyncCommittee, floorlog2, zero_branch,
    };
    use crate::beacon::containers::capella::ExecutionPayloadHeader;

    /// A branch proving `execution_payload` within `BeaconBlockBody`.
    pub type ExecutionBranch = MerkleBranch<{ floorlog2(EXECUTION_PAYLOAD_GINDEX) }>;

    #[derive(
        Debug,
        Clone,
        PartialEq,
        Eq,
        serde::Serialize,
        serde::Deserialize,
        SszEncode,
        SszDecode,
        HashTreeRoot,
    )]
    pub struct LightClientHeader {
        pub beacon: BeaconBlockHeader,
        pub execution: ExecutionPayloadHeader,
        #[serde(with = "crate::beacon::serde_helpers::seq")]
        pub execution_branch: ExecutionBranch,
    }

    impl LightClientHeader {
        /// The specification's `LightClientHeader.empty()`.
        pub fn empty() -> Self {
            Self {
                beacon: BeaconBlockHeader::default(),
                execution: ExecutionPayloadHeader::empty(),
                execution_branch: zero_branch(),
            }
        }
    }

    light_client_containers! {
        finalized_root: FINALIZED_ROOT_GINDEX,
        current_sync_committee: CURRENT_SYNC_COMMITTEE_GINDEX,
        next_sync_committee: NEXT_SYNC_COMMITTEE_GINDEX,
    }
}

/// Deneb's containers: capella's, around a payload header with the blob gas
/// fields.
pub mod deneb {
    use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};

    use super::{
        BeaconBlockHeader, CURRENT_SYNC_COMMITTEE_GINDEX, FINALIZED_ROOT_GINDEX, MerkleBranch,
        NEXT_SYNC_COMMITTEE_GINDEX, Slot, SyncAggregate, SyncCommittee, floorlog2, zero_branch,
    };
    use crate::beacon::containers::deneb::ExecutionPayloadHeader;

    pub use super::capella::ExecutionBranch;

    #[derive(
        Debug,
        Clone,
        PartialEq,
        Eq,
        serde::Serialize,
        serde::Deserialize,
        SszEncode,
        SszDecode,
        HashTreeRoot,
    )]
    pub struct LightClientHeader {
        pub beacon: BeaconBlockHeader,
        pub execution: ExecutionPayloadHeader,
        #[serde(with = "crate::beacon::serde_helpers::seq")]
        pub execution_branch: ExecutionBranch,
    }

    impl LightClientHeader {
        /// The specification's `LightClientHeader.empty()`.
        pub fn empty() -> Self {
            Self {
                beacon: BeaconBlockHeader::default(),
                execution: ExecutionPayloadHeader::empty(),
                execution_branch: zero_branch(),
            }
        }
    }

    light_client_containers! {
        finalized_root: FINALIZED_ROOT_GINDEX,
        current_sync_committee: CURRENT_SYNC_COMMITTEE_GINDEX,
        next_sync_committee: NEXT_SYNC_COMMITTEE_GINDEX,
    }
}

/// Electra's containers, which fulu keeps: deneb's header, with deeper branches
/// into a state of more than 32 fields.
pub mod electra {
    use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};

    use super::{
        CURRENT_SYNC_COMMITTEE_GINDEX_ELECTRA, FINALIZED_ROOT_GINDEX_ELECTRA, MerkleBranch,
        NEXT_SYNC_COMMITTEE_GINDEX_ELECTRA, Slot, SyncAggregate, SyncCommittee, floorlog2,
    };

    pub use super::deneb::{ExecutionBranch, LightClientHeader};

    light_client_containers! {
        finalized_root: FINALIZED_ROOT_GINDEX_ELECTRA,
        current_sync_committee: CURRENT_SYNC_COMMITTEE_GINDEX_ELECTRA,
        next_sync_committee: NEXT_SYNC_COMMITTEE_GINDEX_ELECTRA,
    }
}

/// Gloas's containers: a block no longer carries a payload, so the header keeps
/// only an execution block hash (EIP-7732), and every branch runs through
/// progressive containers (EIP-7688).
pub mod gloas {
    use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};

    use super::{
        BeaconBlockHeader, CURRENT_SYNC_COMMITTEE_GINDEX_GLOAS, EXECUTION_BLOCK_HASH_GINDEX_GLOAS,
        FINALIZED_ROOT_GINDEX_GLOAS, MerkleBranch, NEXT_SYNC_COMMITTEE_GINDEX_GLOAS, Slot,
        SyncAggregate, SyncCommittee, floorlog2, zero_branch,
    };
    use crate::beacon::primitives::ExecutionBlockHash;

    /// A branch proving the execution block hash within `BeaconBlockBody`.
    pub type ExecutionBranch = MerkleBranch<{ floorlog2(EXECUTION_BLOCK_HASH_GINDEX_GLOAS) }>;

    #[derive(
        Debug,
        Clone,
        PartialEq,
        Eq,
        serde::Serialize,
        serde::Deserialize,
        SszEncode,
        SszDecode,
        HashTreeRoot,
    )]
    pub struct LightClientHeader {
        pub beacon: BeaconBlockHeader,
        /// The bid's `parent_block_hash`: the payload this block builds on,
        /// which is settled, unlike the one its bid commits to (`block_hash`),
        /// which may never be revealed.
        pub execution_block_hash: ExecutionBlockHash,
        #[serde(with = "crate::beacon::serde_helpers::seq")]
        pub execution_branch: ExecutionBranch,
    }

    impl LightClientHeader {
        /// The specification's `LightClientHeader.empty()`.
        pub fn empty() -> Self {
            Self {
                beacon: BeaconBlockHeader::default(),
                execution_block_hash: ExecutionBlockHash::ZERO,
                execution_branch: zero_branch(),
            }
        }
    }

    light_client_containers! {
        finalized_root: FINALIZED_ROOT_GINDEX_GLOAS,
        current_sync_committee: CURRENT_SYNC_COMMITTEE_GINDEX_GLOAS,
        next_sync_committee: NEXT_SYNC_COMMITTEE_GINDEX_GLOAS,
    }
}

/// Runs `$body` against whichever fork's container a `$name` holds.
macro_rules! dispatch {
    ($name:ident, $self:expr, |$data:ident| $body:expr) => {
        match $self {
            $name::Altair($data) => $body,
            $name::Bellatrix($data) => $body,
            $name::Capella($data) => $body,
            $name::Deneb($data) => $body,
            $name::Electra($data) => $body,
            $name::Fulu($data) => $body,
            $name::Gloas($data) => $body,
            $name::Heze($data) => $body,
        }
    };
}

/// Turns the `$source` in `$value` into a `$target` of the same fork: `$body`
/// returns the concrete container, which it can name as `$container`.
macro_rules! map_fork {
    ($source:ident => $target:ident, $value:expr, |$data:pat_param, $container:ident| $body:expr) => {
        map_fork!(@arms $source, $target, $value, $data, $container, $body, [
            Altair = altair,
            Bellatrix = altair,
            Capella = capella,
            Deneb = deneb,
            Electra = electra,
            Fulu = electra,
            Gloas = gloas,
            Heze = gloas,
        ])
    };
    (
        @arms $source:ident, $target:ident, $value:expr, $data:pat_param, $container:ident,
        $body:expr, [$($variant:ident = $schema:ident),+ $(,)?]
    ) => {
        match $value {
            $($source::$variant($data) => {
                #[allow(dead_code)]
                type $container = $schema::$target;
                $target::$variant($body)
            })+
        }
    };
}

/// Builds the `$name` of `$fork`: `$body` returns the concrete container, which
/// it names as `$container`. Phase0 has none, and answers `$phase0`.
macro_rules! build_fork {
    ($name:ident, $fork:expr, |$container:ident| $body:expr, phase0: $phase0:expr) => {
        build_fork!(@arms $name, $fork, $container, $body, $phase0, [
            Altair = altair,
            Bellatrix = altair,
            Capella = capella,
            Deneb = deneb,
            Electra = electra,
            Fulu = electra,
            Gloas = gloas,
            Heze = gloas,
        ])
    };
    (
        @arms $name:ident, $fork:expr, $container:ident, $body:expr, $phase0:expr,
        [$($variant:ident = $schema:ident),+ $(,)?]
    ) => {
        match $fork {
            $(ForkName::$variant => {
                type $container = $schema::$name;
                Ok($name::$variant($body))
            })+
            // PQ has no sync committee, so no light client data either.
            ForkName::Phase0 | ForkName::Pq => $phase0,
            ForkName::Lean => lean_fork_unreachable(stringify!($name)),
        }
    };
}

/// Defines the enum holding any fork's `$name`.
macro_rules! light_client_enum {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        ///
        /// `#[serde(untagged)]`: the Beacon API carries the fork beside the
        /// object, never inside it.
        #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
        #[serde(untagged)]
        pub enum $name {
            Altair(altair::$name),
            Bellatrix(altair::$name),
            Capella(capella::$name),
            Deneb(deneb::$name),
            Electra(electra::$name),
            Fulu(electra::$name),
            Gloas(gloas::$name),
            /// Heze keeps gloas's light client containers: its state is a
            /// progressive container whose retired fields stay inactive gaps,
            /// so every proven field keeps gloas's generalized index.
            Heze(gloas::$name),
        }

        impl $name {
            /// The fork this data is from.
            pub fn fork_name(&self) -> ForkName {
                match self {
                    Self::Altair(_) => ForkName::Altair,
                    Self::Bellatrix(_) => ForkName::Bellatrix,
                    Self::Capella(_) => ForkName::Capella,
                    Self::Deneb(_) => ForkName::Deneb,
                    Self::Electra(_) => ForkName::Electra,
                    Self::Fulu(_) => ForkName::Fulu,
                    Self::Gloas(_) => ForkName::Gloas,
                    Self::Heze(_) => ForkName::Heze,
                }
            }

            /// Decodes `fork`'s container, a fork the bytes do not name.
            ///
            /// [`Error::UnsupportedForFork`] for phase0 and PQ, which have no
            /// light client data.
            pub fn from_ssz(fork: ForkName, bytes: &[u8]) -> Result<Self> {
                build_fork!(
                    $name,
                    fork,
                    |Container| Container::from_ssz_bytes(bytes)?,
                    phase0: Err(Error::UnsupportedForFork {
                        function: concat!(stringify!($name), "::from_ssz"),
                        fork,
                    })
                )
            }

            /// The concrete container's encoding, with no fork selector.
            pub fn to_ssz(&self) -> Vec<u8> {
                dispatch!($name, self, |data| data.to_ssz())
            }

            /// The concrete container's root.
            pub fn hash_tree_root(&self) -> Root {
                dispatch!($name, self, |data| data.hash_tree_root())
            }

            /// Deserializes `fork`'s container, a fork the object does not name.
            pub fn deserialize_for_fork<'de, D>(
                fork: ForkName,
                deserializer: D,
            ) -> core::result::Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                build_fork!(
                    $name,
                    fork,
                    |Container| <Container as serde::Deserialize>::deserialize(deserializer)?,
                    phase0: Err(serde::de::Error::custom(format_args!(
                        "{fork} has no light client data"
                    )))
                )
            }
        }
    };
}

light_client_enum! {
    /// A beacon block header, with what its fork proves about execution.
    LightClientHeader
}
light_client_enum! {
    /// A trusted header and its current sync committee.
    LightClientBootstrap
}
light_client_enum! {
    /// A signed header, with the next sync committee and finalized header its
    /// state commits to.
    LightClientUpdate
}
light_client_enum! {
    /// A signed header and the finalized header its state commits to.
    LightClientFinalityUpdate
}
light_client_enum! {
    /// A signed header.
    LightClientOptimisticUpdate
}

/// Takes a concrete header out of a [`LightClientHeader`], refusing one of
/// another schema.
macro_rules! concrete_header {
    ($schema:ident: $($variant:ident)|+) => {
        impl TryFrom<LightClientHeader> for $schema::LightClientHeader {
            type Error = Error;

            fn try_from(header: LightClientHeader) -> Result<Self> {
                match header {
                    $(LightClientHeader::$variant(header))|+ => Ok(header),
                    _ => Err(Error::SpecAssert(
                        "both headers of a light client update use one schema",
                    )),
                }
            }
        }
    };
}

concrete_header!(altair: Altair | Bellatrix);
concrete_header!(capella: Capella);
// Electra's and fulu's header is deneb's, the same type.
concrete_header!(deneb: Deneb | Electra | Fulu);
concrete_header!(gloas: Gloas | Heze);

impl LightClientHeader {
    /// The beacon block header.
    pub fn beacon(&self) -> &BeaconBlockHeader {
        dispatch!(LightClientHeader, self, |header| &header.beacon)
    }

    /// The specification's `LightClientHeader.empty()`, in this header's fork.
    /// An update carries it as `finalized_header` when it finalizes nothing, or
    /// only genesis.
    pub fn empty_like(&self) -> Self {
        map_fork!(LightClientHeader => LightClientHeader, self, |_, Header| Header::empty())
    }

    /// Whether this is [`Self::empty_like`] itself.
    pub fn is_empty(&self) -> bool {
        *self == self.empty_like()
    }
}

impl LightClientBootstrap {
    /// A bootstrap in `header`'s fork. Fails when the branch is not the length
    /// that fork's schema has.
    pub fn new(
        header: LightClientHeader,
        current_sync_committee: SyncCommittee,
        current_sync_committee_branch: Vec<Bytes32>,
    ) -> Result<Self> {
        Ok(
            map_fork!(LightClientHeader => LightClientBootstrap, header, |header, Bootstrap| {
                Bootstrap {
                    header,
                    current_sync_committee,
                    current_sync_committee_branch: current_sync_committee_branch.try_into()?,
                }
            }),
        )
    }

    /// The trusted header.
    pub fn header(&self) -> LightClientHeader {
        map_fork!(LightClientBootstrap => LightClientHeader, self, |data, Header| {
            data.header.clone()
        })
    }

    /// The current sync committee of the header's state.
    pub fn current_sync_committee(&self) -> &SyncCommittee {
        dispatch!(LightClientBootstrap, self, |data| {
            &data.current_sync_committee
        })
    }

    /// The branch proving [`Self::current_sync_committee`].
    pub fn current_sync_committee_branch(&self) -> &[Bytes32] {
        dispatch!(LightClientBootstrap, self, |data| {
            &data.current_sync_committee_branch
        })
    }
}

impl LightClientUpdate {
    /// Whether [`Self::from_ssz`] would decode `bytes` as `fork`'s update,
    /// with its error when not, for a caller that passes the bytes on and has
    /// no use for the update: nearly all of one is the sync committee, which
    /// is measured here and not copied out.
    pub fn check_ssz(fork: ForkName, bytes: &[u8]) -> Result<()> {
        match fork {
            ForkName::Altair | ForkName::Bellatrix => {
                altair::LightClientUpdateShape::from_ssz_bytes(bytes).map(drop)?
            }
            ForkName::Capella => {
                capella::LightClientUpdateShape::from_ssz_bytes(bytes).map(drop)?
            }
            ForkName::Deneb => deneb::LightClientUpdateShape::from_ssz_bytes(bytes).map(drop)?,
            ForkName::Electra | ForkName::Fulu => {
                electra::LightClientUpdateShape::from_ssz_bytes(bytes).map(drop)?
            }
            ForkName::Gloas | ForkName::Heze => {
                gloas::LightClientUpdateShape::from_ssz_bytes(bytes).map(drop)?
            }
            ForkName::Phase0 | ForkName::Pq => {
                return Err(Error::UnsupportedForFork {
                    function: "LightClientUpdate::check_ssz",
                    fork,
                });
            }
            ForkName::Lean => lean_fork_unreachable("LightClientUpdate::check_ssz"),
        }
        Ok(())
    }

    /// An update in `attested_header`'s fork, with each half it proves and the
    /// specification's empty values for one it does not.
    ///
    /// Fails when a branch is not the length that fork's schema has, or
    /// `finality`'s header is of another schema.
    pub fn new(
        attested_header: LightClientHeader,
        next_sync_committee: Option<(SyncCommittee, Vec<Bytes32>)>,
        finality: Option<(LightClientHeader, Vec<Bytes32>)>,
        sync_aggregate: SyncAggregate,
        signature_slot: Slot,
    ) -> Result<Self> {
        let empty_header = attested_header.empty_like();
        Ok(
            map_fork!(LightClientHeader => LightClientUpdate, attested_header, |attested_header, Update| {
                let (next_sync_committee, next_sync_committee_branch) = match next_sync_committee {
                    Some((committee, branch)) => (committee, branch.try_into()?),
                    None => (SyncCommittee::empty(), zero_branch()),
                };
                let (finalized_header, finality_branch) = match finality {
                    Some((header, branch)) => (header.try_into()?, branch.try_into()?),
                    None => (empty_header.try_into()?, zero_branch()),
                };
                Update {
                    attested_header,
                    next_sync_committee,
                    next_sync_committee_branch,
                    finalized_header,
                    finality_branch,
                    sync_aggregate,
                    signature_slot,
                }
            }),
        )
    }

    /// The header the sync committee attested to.
    pub fn attested_header(&self) -> LightClientHeader {
        map_fork!(LightClientUpdate => LightClientHeader, self, |data, Header| {
            data.attested_header.clone()
        })
    }

    /// [`Self::attested_header`]'s beacon block header, by reference.
    pub fn attested_beacon(&self) -> &BeaconBlockHeader {
        dispatch!(LightClientUpdate, self, |data| &data.attested_header.beacon)
    }

    /// The finalized header, or an empty one.
    pub fn finalized_header(&self) -> LightClientHeader {
        map_fork!(LightClientUpdate => LightClientHeader, self, |data, Header| {
            data.finalized_header.clone()
        })
    }

    /// [`Self::finalized_header`]'s beacon block header, by reference.
    pub fn finalized_beacon(&self) -> &BeaconBlockHeader {
        dispatch!(LightClientUpdate, self, |data| &data
            .finalized_header
            .beacon)
    }

    /// Takes the attested header for the finalized one, as a light client
    /// store's forced update does.
    pub fn finalize_attested_header(&mut self) {
        dispatch!(LightClientUpdate, self, |data| {
            data.finalized_header = data.attested_header.clone()
        })
    }

    /// The next sync committee, or an empty one.
    pub fn next_sync_committee(&self) -> &SyncCommittee {
        dispatch!(LightClientUpdate, self, |data| &data.next_sync_committee)
    }

    /// The branch proving [`Self::next_sync_committee`], all zero when the
    /// update carries none.
    pub fn next_sync_committee_branch(&self) -> &[Bytes32] {
        dispatch!(LightClientUpdate, self, |data| {
            &data.next_sync_committee_branch
        })
    }

    /// The branch proving the finalized block's root, all zero when the update
    /// carries none.
    pub fn finality_branch(&self) -> &[Bytes32] {
        dispatch!(LightClientUpdate, self, |data| &data.finality_branch)
    }

    /// Who signed the attested header, and their aggregate signature.
    pub fn sync_aggregate(&self) -> &SyncAggregate {
        dispatch!(LightClientUpdate, self, |data| &data.sync_aggregate)
    }

    /// The slot the aggregate was created at (untrusted).
    pub fn signature_slot(&self) -> Slot {
        dispatch!(LightClientUpdate, self, |data| data.signature_slot)
    }
}

impl From<&LightClientUpdate> for LightClientFinalityUpdate {
    fn from(update: &LightClientUpdate) -> Self {
        map_fork!(LightClientUpdate => LightClientFinalityUpdate, update, |update, Update| {
            Update::from(update)
        })
    }
}

impl From<&LightClientUpdate> for LightClientOptimisticUpdate {
    fn from(update: &LightClientUpdate) -> Self {
        map_fork!(LightClientUpdate => LightClientOptimisticUpdate, update, |update, Update| {
            Update::from(update)
        })
    }
}

// ---------------------------------------------------------------------------
// The updates response, in SSZ
// ---------------------------------------------------------------------------

/// The most chunks one SSZ `light_client/updates` response holds, the Beacon
/// API's bound on its updates (`MAX_REQUEST_LIGHT_CLIENT_UPDATES`,
/// `altair/light-client/p2p-interface.md`).
pub const MAX_UPDATE_CHUNKS: usize = 128;

/// Why an SSZ `light_client/updates` response cannot be written or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UpdateChunkError {
    #[error("a light client update is too long for a chunk's length prefix")]
    TooLong,
    #[error("a chunk's length prefix is cut short")]
    IncompleteLength,
    #[error("a chunk is shorter than the fork digest it starts with")]
    ShorterThanDigest,
    #[error("a chunk's length runs past the end of the response")]
    PastEnd,
    #[error("a response holds at most {MAX_UPDATE_CHUNKS} chunks")]
    TooManyChunks,
}

/// Appends one chunk of an SSZ `light_client/updates` response to `out`:
/// `length (u64, little-endian) | fork digest | update`, with `length`
/// counting the digest and the update and not itself.
pub fn push_update_chunk(
    out: &mut Vec<u8>,
    fork_digest: ForkDigest,
    update: &[u8],
) -> core::result::Result<(), UpdateChunkError> {
    let length = update
        .len()
        .checked_add(fork_digest.len())
        .and_then(|length| u64::try_from(length).ok())
        .ok_or(UpdateChunkError::TooLong)?;
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&fork_digest);
    out.extend_from_slice(update);
    Ok(())
}

/// Splits an SSZ `light_client/updates` response into the fork digest and the
/// encoded update of each chunk, in order; no chunk is an empty response.
///
/// The updates are not decoded: a digest names a fork only together with a
/// chain's schedule, and two chunks of one response can be in different
/// forks. Every byte has to belong to a chunk, so a length of less than a
/// digest, one past the end, or bytes left over after the last whole chunk
/// all refuse the response, and so does a chunk past [`MAX_UPDATE_CHUNKS`].
pub fn split_update_chunks(
    body: &[u8],
) -> core::result::Result<Vec<(ForkDigest, &[u8])>, UpdateChunkError> {
    let mut chunks = Vec::new();
    let mut remaining = body;
    while !remaining.is_empty() {
        if chunks.len() == MAX_UPDATE_CHUNKS {
            return Err(UpdateChunkError::TooManyChunks);
        }
        let (length, rest) = remaining
            .split_first_chunk::<8>()
            .ok_or(UpdateChunkError::IncompleteLength)?;
        // Compared with what is left rather than added to a position, so a
        // length of up to `u64::MAX` cannot overflow.
        let length = usize::try_from(u64::from_le_bytes(*length))
            .ok()
            .filter(|&length| length <= rest.len())
            .ok_or(UpdateChunkError::PastEnd)?;
        let (chunk, rest) = rest.split_at(length);
        let (fork_digest, update) = chunk
            .split_first_chunk::<4>()
            .ok_or(UpdateChunkError::ShorterThanDigest)?;
        chunks.push((*fork_digest, update));
        remaining = rest;
    }
    Ok(chunks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::preset;
    use crate::beacon::primitives::{BlsPubkey, BlsSignature};

    /// The forks with light client data.
    fn forks() -> impl Iterator<Item = ForkName> {
        ForkName::ALL
            .into_iter()
            .filter(|fork| has_light_client_data(*fork))
    }

    fn beacon(seed: u8) -> BeaconBlockHeader {
        BeaconBlockHeader {
            slot: u64::MAX - u64::from(seed),
            proposer_index: u64::from(seed),
            parent_root: Root::repeat_byte(seed),
            state_root: Root::repeat_byte(seed + 1),
            body_root: Root::repeat_byte(seed + 2),
        }
    }

    fn branch(seed: u8, gindex: GeneralizedIndex) -> Vec<Bytes32> {
        (0..floorlog2(gindex))
            .map(|level| Bytes32::repeat_byte(seed + level as u8))
            .collect()
    }

    /// A header with every field set, `extra_data` aside.
    fn header(fork: ForkName, seed: u8) -> LightClientHeader {
        use crate::beacon::containers;

        let beacon = beacon(seed);
        let deneb = || {
            let mut execution = containers::deneb::ExecutionPayloadHeader::empty();
            execution.block_number = u64::from(seed) + 1;
            execution.base_fee_per_gas = 7u64.into();
            execution.block_hash = Root::repeat_byte(seed);
            execution.logs_bloom[3] = seed;
            execution.excess_blob_gas = 9;
            deneb::LightClientHeader {
                beacon: beacon.clone(),
                execution,
                execution_branch: branch(seed, EXECUTION_PAYLOAD_GINDEX).try_into().unwrap(),
            }
        };
        match fork {
            ForkName::Altair => LightClientHeader::Altair(altair::LightClientHeader { beacon }),
            ForkName::Bellatrix => {
                LightClientHeader::Bellatrix(altair::LightClientHeader { beacon })
            }
            ForkName::Capella => {
                let mut execution = containers::capella::ExecutionPayloadHeader::empty();
                execution.gas_limit = 30_000_000;
                execution.block_hash = Root::repeat_byte(seed);
                LightClientHeader::Capella(capella::LightClientHeader {
                    beacon,
                    execution,
                    execution_branch: branch(seed, EXECUTION_PAYLOAD_GINDEX).try_into().unwrap(),
                })
            }
            ForkName::Deneb => LightClientHeader::Deneb(deneb()),
            ForkName::Electra => LightClientHeader::Electra(deneb()),
            ForkName::Fulu => LightClientHeader::Fulu(deneb()),
            ForkName::Gloas => LightClientHeader::Gloas(gloas::LightClientHeader {
                beacon,
                execution_block_hash: Root::repeat_byte(seed),
                execution_branch: branch(seed, EXECUTION_BLOCK_HASH_GINDEX_GLOAS)
                    .try_into()
                    .unwrap(),
            }),
            ForkName::Heze => LightClientHeader::Heze(gloas::LightClientHeader {
                beacon,
                execution_block_hash: Root::repeat_byte(seed),
                execution_branch: branch(seed, EXECUTION_BLOCK_HASH_GINDEX_GLOAS)
                    .try_into()
                    .unwrap(),
            }),
            ForkName::Phase0 | ForkName::Pq | ForkName::Lean => {
                unreachable!("{fork} has no light client data")
            }
        }
    }

    fn committee(seed: u8) -> SyncCommittee {
        let mut committee = SyncCommittee::empty();
        committee.pubkeys[0] = BlsPubkey([seed; 48]);
        committee.aggregate_pubkey = BlsPubkey([seed + 1; 48]);
        committee
    }

    fn aggregate() -> SyncAggregate {
        let mut aggregate = SyncAggregate::default();
        aggregate.sync_committee_bits.set(1, true).unwrap();
        aggregate.sync_committee_signature = BlsSignature([5; 96]);
        aggregate
    }

    /// `(finality, current, next)` as the specification numbers them, written
    /// out rather than read from this module's constants.
    fn state_gindices(fork: ForkName) -> (u64, u64, u64) {
        match schema(fork) {
            ForkName::Electra => (169, 86, 87),
            ForkName::Gloas => (735, 2945, 2946),
            _ => (105, 54, 55),
        }
    }

    fn bootstrap(fork: ForkName) -> LightClientBootstrap {
        let (_, current, _) = state_gindices(fork);
        LightClientBootstrap::new(header(fork, 1), committee(2), branch(3, current)).unwrap()
    }

    fn update(fork: ForkName) -> LightClientUpdate {
        let (finality, _, next) = state_gindices(fork);
        LightClientUpdate::new(
            header(fork, 1),
            Some((committee(2), branch(3, next))),
            Some((header(fork, 4), branch(5, finality))),
            aggregate(),
            u64::MAX,
        )
        .unwrap()
    }

    /// Checking an update's bytes refuses exactly what decoding them does, in
    /// every fork: cut short or run on by any length (a later schema's header
    /// ends in a list, so some longer ones decode), with any one byte changed,
    /// and as another fork's.
    #[test]
    fn checking_an_update_agrees_with_decoding_it() {
        let agree = |fork: ForkName, bytes: &[u8], what: &dyn std::fmt::Display| {
            let decodes = LightClientUpdate::from_ssz(fork, bytes).is_ok();
            let checks = LightClientUpdate::check_ssz(fork, bytes).is_ok();
            assert_eq!(checks, decodes, "{fork}: {what}");
            decodes
        };
        for fork in forks() {
            let encoded = update(fork).to_ssz();
            assert!(agree(fork, &encoded, &"as encoded"));
            for length in 0..encoded.len() {
                assert!(!agree(fork, &encoded[..length], &length));
            }
            let mut longer = encoded.clone();
            for extra in 1..=40 {
                longer.push(0);
                agree(fork, &longer, &format_args!("{extra} more"));
            }
            let mut refused = 0;
            let mut changed = encoded.clone();
            for at in 0..encoded.len() {
                changed[at] ^= 0xff;
                refused += usize::from(!agree(fork, &changed, &format_args!("byte {at}")));
                changed[at] = encoded[at];
            }
            // Altair's and gloas's have no offset to get wrong.
            let is_fixed = matches!(schema(fork), ForkName::Altair | ForkName::Gloas);
            assert_eq!(refused == 0, is_fixed, "{fork}");
            for other in forks() {
                agree(other, &encoded, &format_args!("as {other}'s"));
            }
        }
        assert!(LightClientUpdate::check_ssz(ForkName::Phase0, &[]).is_err());
    }

    /// Both encodings of every container come back unchanged in every fork, and
    /// the fork is never part of either.
    #[test]
    fn every_container_round_trips_in_both_encodings() {
        macro_rules! check {
            ($name:ident, $fork:expr, $value:expr) => {{
                let value: $name = $value;
                assert_eq!(value.fork_name(), $fork);
                assert_eq!(
                    $name::from_ssz($fork, &value.to_ssz()).unwrap(),
                    value,
                    "{} SSZ",
                    $fork
                );
                let json = serde_json::to_string(&value).unwrap();
                let back = $name::deserialize_for_fork(
                    $fork,
                    &mut serde_json::Deserializer::from_str(&json),
                )
                .unwrap();
                assert_eq!(back, value, "{} JSON", $fork);
                assert_eq!(back.hash_tree_root(), value.hash_tree_root());
                assert!($name::from_ssz(ForkName::Phase0, &value.to_ssz()).is_err());
            }};
        }

        for fork in forks() {
            let update = update(fork);
            check!(LightClientHeader, fork, header(fork, 1));
            check!(LightClientBootstrap, fork, bootstrap(fork));
            check!(LightClientFinalityUpdate, fork, (&update).into());
            check!(LightClientOptimisticUpdate, fork, (&update).into());
            check!(LightClientUpdate, fork, update.clone());
        }
    }

    /// The Beacon API's conventions: quoted integers, prefixed hex, a branch as
    /// an array of nodes, and the specification's field names.
    #[test]
    fn json_follows_the_beacon_api() {
        let json = serde_json::to_value(update(ForkName::Gloas)).unwrap();
        assert_eq!(
            json["attested_header"]["beacon"]["slot"],
            (u64::MAX - 1).to_string()
        );
        assert_eq!(json["signature_slot"], u64::MAX.to_string());
        assert_eq!(
            json["attested_header"]["execution_block_hash"],
            format!("0x{}", "01".repeat(32))
        );
        assert_eq!(json["finality_branch"].as_array().unwrap().len(), 9);
        assert_eq!(
            json["next_sync_committee_branch"].as_array().unwrap().len(),
            11
        );
        assert_eq!(
            json["next_sync_committee"]["pubkeys"]
                .as_array()
                .unwrap()
                .len(),
            preset::sync_committee_size()
        );
        let bits = json["sync_aggregate"]["sync_committee_bits"]
            .as_str()
            .unwrap();
        assert!(bits.starts_with("0x02"), "{bits}");
        assert_eq!(bits.len(), 2 + preset::sync_committee_size() / 4);

        let json = serde_json::to_value(header(ForkName::Deneb, 1)).unwrap();
        assert_eq!(json["execution"]["block_number"], "2");
        assert_eq!(json["execution"]["base_fee_per_gas"], "7");
        assert_eq!(json["execution"]["excess_blob_gas"], "9");
        assert_eq!(json["execution"]["extra_data"], "0x");
        assert_eq!(json["execution_branch"].as_array().unwrap().len(), 4);
    }

    /// A committee or a branch of another length is another schema's, so it is
    /// refused rather than padded or cut.
    #[test]
    fn json_of_the_wrong_length_is_refused() {
        for field in ["next_sync_committee_branch", "finality_branch"] {
            let mut json = serde_json::to_value(update(ForkName::Electra)).unwrap();
            json[field].as_array_mut().unwrap().pop();
            assert!(
                LightClientUpdate::deserialize_for_fork(ForkName::Electra, json).is_err(),
                "{field}"
            );
        }
        let mut json = serde_json::to_value(bootstrap(ForkName::Altair)).unwrap();
        json["current_sync_committee"]["pubkeys"]
            .as_array_mut()
            .unwrap()
            .pop();
        assert!(LightClientBootstrap::deserialize_for_fork(ForkName::Altair, json).is_err());
    }

    /// The encoded sizes worked out by hand from the specification's field
    /// lists at mainnet's 512 seats, with no `extra_data`: header, bootstrap,
    /// update, finality update, optimistic update.
    #[test]
    fn encoded_sizes_are_the_specifications() {
        let seats_missing = preset::mainnet::SYNC_COMMITTEE_SIZE - preset::sync_committee_size();
        let committee = seats_missing * 48;
        let bits = seats_missing / 8;

        for fork in forks() {
            let [
                header_size,
                bootstrap_size,
                update_size,
                finality_size,
                optimistic_size,
            ] = match schema(fork) {
                ForkName::Altair => [112, 24_896, 25_368, 584, 280],
                ForkName::Capella => [812, 25_600, 26_776, 1_992, 984],
                ForkName::Deneb => [828, 25_616, 26_808, 2_024, 1_000],
                ForkName::Electra => [828, 25_648, 26_872, 2_056, 1_000],
                ForkName::Gloas => [496, 25_472, 26_424, 1_448, 664],
                other => unreachable!("{other} is not a schema"),
            };
            let update = update(fork);
            assert_eq!(header(fork, 1).to_ssz().len(), header_size, "{fork}");
            assert_eq!(
                bootstrap(fork).to_ssz().len(),
                bootstrap_size - committee,
                "{fork}"
            );
            assert_eq!(
                update.to_ssz().len(),
                update_size - committee - bits,
                "{fork}"
            );
            assert_eq!(
                LightClientFinalityUpdate::from(&update).to_ssz().len(),
                finality_size - bits,
                "{fork}"
            );
            assert_eq!(
                LightClientOptimisticUpdate::from(&update).to_ssz().len(),
                optimistic_size - bits,
                "{fork}"
            );
        }
    }

    #[test]
    fn an_update_without_a_half_holds_the_specifications_empty_values() {
        for fork in forks() {
            let update =
                LightClientUpdate::new(header(fork, 1), None, None, aggregate(), 7).unwrap();
            assert!(update.next_sync_committee().is_empty());
            assert!(update.finalized_header().is_empty());
            assert!(!update.attested_header().is_empty());
            let zero = |branch: &[Bytes32]| branch.iter().all(Bytes32::is_zero);
            assert!(zero(update.next_sync_committee_branch()));
            assert!(zero(update.finality_branch()));
        }
        assert_eq!(
            SyncCommittee::empty(),
            SyncCommittee::from_ssz_bytes(&vec![0; 48 * (preset::sync_committee_size() + 1)])
                .unwrap()
        );
        assert!(!committee(1).is_empty());
    }

    /// What is written splits back into the same chunks, and a framing that
    /// does not account for every byte is refused whole.
    #[test]
    fn update_chunks_split_back_into_what_was_written() {
        let chunks: [(ForkDigest, Vec<u8>); 3] = [
            ([1; 4], update(ForkName::Altair).to_ssz()),
            ([2; 4], update(ForkName::Gloas).to_ssz()),
            ([3; 4], Vec::new()),
        ];
        let mut body = Vec::new();
        for (digest, update) in &chunks {
            push_update_chunk(&mut body, *digest, update).unwrap();
        }
        let split: Vec<_> = split_update_chunks(&body)
            .unwrap()
            .into_iter()
            .map(|(digest, update)| (digest, update.to_vec()))
            .collect();
        assert_eq!(split, chunks);
        assert!(split_update_chunks(&[]).unwrap().is_empty());

        let last_length = body.len() - 12;
        for (length, error) in [
            (0u64, UpdateChunkError::ShorterThanDigest),
            (3, UpdateChunkError::ShorterThanDigest),
            (5, UpdateChunkError::PastEnd),
            (u64::MAX, UpdateChunkError::PastEnd),
        ] {
            let mut body = body.clone();
            body[last_length..][..8].copy_from_slice(&length.to_le_bytes());
            assert_eq!(split_update_chunks(&body), Err(error), "{length}");
        }
        let mut trailing = body.clone();
        trailing.push(0);
        assert_eq!(
            split_update_chunks(&trailing),
            Err(UpdateChunkError::IncompleteLength)
        );
    }

    #[test]
    fn a_response_holds_at_most_128_update_chunks() {
        let mut body = Vec::new();
        for _ in 0..MAX_UPDATE_CHUNKS {
            push_update_chunk(&mut body, [1; 4], &[2]).unwrap();
        }
        assert_eq!(split_update_chunks(&body).unwrap().len(), 128);
        push_update_chunk(&mut body, [1; 4], &[2]).unwrap();
        assert_eq!(
            split_update_chunks(&body),
            Err(UpdateChunkError::TooManyChunks)
        );
    }

    /// The two headers of an update cannot come from two schemas.
    #[test]
    fn an_update_refuses_a_finalized_header_of_another_schema() {
        let (finality, _, _) = state_gindices(ForkName::Gloas);
        let mixed = LightClientUpdate::new(
            header(ForkName::Gloas, 1),
            None,
            Some((header(ForkName::Deneb, 4), branch(5, finality))),
            aggregate(),
            7,
        );
        assert!(mixed.is_err());
    }
}
