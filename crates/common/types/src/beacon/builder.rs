//! The builder API's own containers (`ethereum/builder-specs`), which the
//! MEV-Boost relay flow exchanges between a validator client, this node and a
//! relay.
//!
//! Not consensus containers: nothing here enters a state. Registrations and
//! bids are signed over their own roots, and [`BlindedBeaconBlock`]'s root must
//! also equal the full block's, which it does because a payload header's root
//! is the root of the payload it summarizes. That equality is what lets a
//! validator sign a blinded block for a full one it never sees.
//!
//! The relay flow's containers are electra and fulu shapes only, which are
//! identical, as the consensus containers they extend are. Gloas's builder
//! containers (request authentication, bid-request entries, builder
//! preferences) are at the end of the file.

use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::SszList;

use crate::beacon::containers::altair::SyncAggregate;
use crate::beacon::containers::capella::SignedBLSToExecutionChange;
use crate::beacon::containers::deneb::{ExecutionPayloadHeader, KzgCommitments};
use crate::beacon::containers::electra::{
    self, Attestations, AttesterSlashings, ExecutionRequests,
};
use crate::beacon::containers::shared::{Deposit, Eth1Data, ProposerSlashing, SignedVoluntaryExit};
use crate::beacon::preset;
use crate::beacon::primitives::{
    BlsPubkey, BlsSignature, Bytes32, ExecutionAddress, Root, Slot, Uint256, ValidatorIndex,
};

// ---------------------------------------------------------------------------
// Registrations
// ---------------------------------------------------------------------------

/// A validator's building preferences, as it sends them to builders through
/// its beacon node (`registerValidator`), builder-specs `bellatrix/builder.md`.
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
pub struct ValidatorRegistrationV1 {
    pub fee_recipient: ExecutionAddress,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub gas_limit: u64,
    /// Seconds since the Unix epoch. Builders sequence a validator's
    /// registrations by this and reject one older than the latest they hold.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub timestamp: u64,
    pub pubkey: BlsPubkey,
}

/// A [`ValidatorRegistrationV1`] signed by its validator under
/// [`DOMAIN_APPLICATION_BUILDER`](crate::beacon::constants::DOMAIN_APPLICATION_BUILDER).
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
pub struct SignedValidatorRegistrationV1 {
    pub message: ValidatorRegistrationV1,
    pub signature: BlsSignature,
}

/// The `registerValidator` request body's SSZ form, in both the Beacon API
/// and the builder API.
pub type SignedValidatorRegistrations =
    SszList<SignedValidatorRegistrationV1, { preset::VALIDATOR_REGISTRY_LIMIT }>;

// ---------------------------------------------------------------------------
// Bids
// ---------------------------------------------------------------------------

/// A relay's offer of an execution payload, builder-specs `electra/builder.md`
/// (fulu leaves it unchanged): the payload's header, its blob commitments and
/// execution requests, and what it pays.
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
pub struct BuilderBid {
    pub header: ExecutionPayloadHeader,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub blob_kzg_commitments: KzgCommitments,
    pub execution_requests: ExecutionRequests,
    /// What the proposer is paid, in Wei.
    pub value: Uint256,
    /// The key the bid is signed with, under
    /// [`DOMAIN_APPLICATION_BUILDER`](crate::beacon::constants::DOMAIN_APPLICATION_BUILDER).
    pub pubkey: BlsPubkey,
}

/// A [`BuilderBid`] signed by its `pubkey` under
/// [`DOMAIN_APPLICATION_BUILDER`](crate::beacon::constants::DOMAIN_APPLICATION_BUILDER).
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
pub struct SignedBuilderBid {
    pub message: BuilderBid,
    pub signature: BlsSignature,
}

// ---------------------------------------------------------------------------
// Blinded blocks
// ---------------------------------------------------------------------------

/// [`electra::BeaconBlockBody`] with the payload's header in place of the
/// payload, builder-specs `electra/builder.md`. Otherwise the same container
/// field for field, which is why its root equals the full body's.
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
pub struct BlindedBeaconBlockBody {
    pub randao_reveal: BlsSignature,
    pub eth1_data: Eth1Data,
    pub graffiti: Bytes32,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub proposer_slashings: SszList<ProposerSlashing, { preset::MAX_PROPOSER_SLASHINGS }>,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub attester_slashings: AttesterSlashings,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub attestations: Attestations,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub deposits: SszList<Deposit, { preset::MAX_DEPOSITS }>,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub voluntary_exits: SszList<SignedVoluntaryExit, { preset::MAX_VOLUNTARY_EXITS }>,
    pub sync_aggregate: SyncAggregate,
    pub execution_payload_header: ExecutionPayloadHeader,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub bls_to_execution_changes:
        SszList<SignedBLSToExecutionChange, { preset::MAX_BLS_TO_EXECUTION_CHANGES }>,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub blob_kzg_commitments: KzgCommitments,
    pub execution_requests: ExecutionRequests,
}

impl BlindedBeaconBlockBody {
    /// `body` with its payload swapped for `execution_payload_header`.
    ///
    /// The header is taken as given, so the result's root equals `body`'s only
    /// when the header is `body.execution_payload`'s own. Blinded block
    /// production relies on the header being kept as given: it builds the body
    /// around a stand-in payload and blinds it with the builder's header.
    pub fn from_parts(
        body: electra::BeaconBlockBody,
        execution_payload_header: ExecutionPayloadHeader,
    ) -> Self {
        Self {
            randao_reveal: body.randao_reveal,
            eth1_data: body.eth1_data,
            graffiti: body.graffiti,
            proposer_slashings: body.proposer_slashings,
            attester_slashings: body.attester_slashings,
            attestations: body.attestations,
            deposits: body.deposits,
            voluntary_exits: body.voluntary_exits,
            sync_aggregate: body.sync_aggregate,
            execution_payload_header,
            bls_to_execution_changes: body.bls_to_execution_changes,
            blob_kzg_commitments: body.blob_kzg_commitments,
            execution_requests: body.execution_requests,
        }
    }
}

/// Blinds a full body: its payload replaced by that payload's own header.
impl From<electra::BeaconBlockBody> for BlindedBeaconBlockBody {
    fn from(body: electra::BeaconBlockBody) -> Self {
        let header = ExecutionPayloadHeader::from(&body.execution_payload);
        Self::from_parts(body, header)
    }
}

/// [`electra::BeaconBlock`] around a [`BlindedBeaconBlockBody`]. What a
/// validator signs when a builder supplies the payload.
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
pub struct BlindedBeaconBlock {
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub slot: Slot,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub proposer_index: ValidatorIndex,
    pub parent_root: Root,
    pub state_root: Root,
    pub body: BlindedBeaconBlockBody,
}

impl BlindedBeaconBlock {
    /// `block` with its body's payload swapped for `execution_payload_header`;
    /// see [`BlindedBeaconBlockBody::from_parts`]. The block's `state_root` is
    /// copied as is, so a caller passing a header other than the payload's own
    /// must recompute it, as blinded block production does.
    pub fn from_parts(
        block: electra::BeaconBlock,
        execution_payload_header: ExecutionPayloadHeader,
    ) -> Self {
        Self {
            slot: block.slot,
            proposer_index: block.proposer_index,
            parent_root: block.parent_root,
            state_root: block.state_root,
            body: BlindedBeaconBlockBody::from_parts(block.body, execution_payload_header),
        }
    }
}

/// Blinds a full block: its payload replaced by that payload's own header,
/// keeping the block's root.
impl From<electra::BeaconBlock> for BlindedBeaconBlock {
    fn from(block: electra::BeaconBlock) -> Self {
        let header = ExecutionPayloadHeader::from(&block.body.execution_payload);
        Self::from_parts(block, header)
    }
}

/// A [`BlindedBeaconBlock`] signed by its proposer under the full block's
/// domain, `DOMAIN_BEACON_PROPOSER`, since the two share a root.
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
pub struct SignedBlindedBeaconBlock {
    pub message: BlindedBeaconBlock,
    pub signature: BlsSignature,
}

// ---------------------------------------------------------------------------
// Gloas: request authentication, bid requests and builder preferences
// ---------------------------------------------------------------------------
//
// builder-specs `gloas/validator.md` and `gloas/builder.md`, plus the
// beacon-APIs' `BuilderEntry`/`BuilderConfig` (`types/gloas/builder_entry.yaml`)
// a validator client sends with `produceBlockV4`. Here rather than with the
// API because both sides of it need them: the beacon node decodes and
// forwards them, the validator client builds and signs them.

/// The most builder entries one `BuilderConfig` carries.
pub const MAX_BUILDER_ENTRIES: usize = 64;
/// The longest builder URL, in bytes.
pub const MAX_BUILDER_URL_SIZE: usize = 2048;
/// The most builder keys one entry restricts its bids to.
pub const MAX_BUILDER_PUBKEYS: usize = 64;
/// The longest `BuilderRequestAuth.data`, in bytes.
pub const MAX_BUILDER_AUTH_DATA_SIZE: usize = 4096;

/// What a proposer authorizes a builder request with: opaque bytes agreed
/// with the builder (by default its URL's host, see builder-specs'
/// "default auth data") and the proposal slot they authorize.
///
/// Signed under `DOMAIN_BUILDER_REQUEST_AUTH`
/// ([`compute_builder_request_auth_domain`](crate::beacon::signing::compute_builder_request_auth_domain)).
/// `Debug` shows `data`'s length only: it may be a credential.
#[derive(
    Clone,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    SszEncode,
    SszDecode,
    HashTreeRoot,
)]
pub struct BuilderRequestAuth {
    #[serde(with = "crate::beacon::serde_helpers::ssz_hex")]
    pub data: SszList<u8, MAX_BUILDER_AUTH_DATA_SIZE>,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub slot: Slot,
}

impl std::fmt::Debug for BuilderRequestAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuilderRequestAuth")
            .field("data_len", &self.data.len())
            .field("slot", &self.slot)
            .finish()
    }
}

/// A [`BuilderRequestAuth`] signed by the proposer. A beacon node forwards
/// both halves byte for byte.
#[derive(
    Debug,
    Clone,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    SszEncode,
    SszDecode,
    HashTreeRoot,
)]
pub struct SignedBuilderRequestAuth {
    pub message: BuilderRequestAuth,
    pub signature: BlsSignature,
}

/// The URL as the SSZ containers hold it (UTF-8 bytes) and JSON writes it (a
/// string).
pub mod url_text {
    use super::{MAX_BUILDER_URL_SIZE, SszList};

    pub fn serialize<S: serde::Serializer>(
        value: &SszList<u8, MAX_BUILDER_URL_SIZE>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&String::from_utf8_lossy(value))
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<SszList<u8, MAX_BUILDER_URL_SIZE>, D::Error> {
        let text = <String as serde::Deserialize>::deserialize(deserializer)?;
        SszList::try_from(text.into_bytes())
            .map_err(|_| serde::de::Error::custom("url exceeds MAX_BUILDER_URL_SIZE"))
    }
}

/// One builder a block-production request asks for a bid
/// (beacon-APIs `Gloas.BuilderEntry`), fully resolved: every field present.
///
/// `Debug` shows the URL's length only, since a URL may carry credentials
/// (`https://user:pw@...`), and the auth's `data` likewise.
#[derive(
    Clone, Default, PartialEq, Eq, SszEncode, SszDecode, serde::Serialize, serde::Deserialize,
)]
pub struct BuilderEntry {
    #[serde(with = "url_text")]
    pub url: SszList<u8, MAX_BUILDER_URL_SIZE>,
    pub auth: SignedBuilderRequestAuth,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub builder_pubkeys: SszList<BlsPubkey, MAX_BUILDER_PUBKEYS>,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub max_execution_payment: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub min_bid: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub builder_boost_factor: u64,
}

impl std::fmt::Debug for BuilderEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuilderEntry")
            .field("url_len", &self.url.len())
            .field("auth", &self.auth)
            .field("builder_pubkeys", &self.builder_pubkeys.len())
            .field("max_execution_payment", &self.max_execution_payment)
            .field("min_bid", &self.min_bid)
            .field("builder_boost_factor", &self.builder_boost_factor)
            .finish()
    }
}

/// The resolved per-key builder configuration of one `produceBlockV4`
/// request (beacon-APIs `Gloas.BuilderConfig`).
#[derive(
    Debug, Clone, Default, PartialEq, Eq, SszEncode, SszDecode, serde::Serialize, serde::Deserialize,
)]
pub struct BuilderConfig {
    /// Minimum total payment, in Gwei, accepted from a p2p bid.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub min_bid: u64,
    /// Percentage multiplier applied to a p2p bid against the local build.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub builder_boost_factor: u64,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub builders: SszList<BuilderEntry, MAX_BUILDER_ENTRIES>,
}

/// What a proposer tells a builder ahead of its slot (builder-specs
/// `BuilderPreferences`).
#[derive(
    Debug,
    Clone,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    SszEncode,
    SszDecode,
    HashTreeRoot,
)]
pub struct BuilderPreferences {
    /// The cap, in Gwei, on the execution payment a bid is valued with.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub max_execution_payment: u64,
}

/// The body of builder-specs' `submitBuilderPreferences`
/// (`POST /eth/v1/builder/builder_preferences/{proposer_pubkey}`).
#[derive(
    Debug,
    Clone,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    SszEncode,
    SszDecode,
    HashTreeRoot,
)]
pub struct BuilderPreferencesRequest {
    pub preferences: BuilderPreferences,
    pub auth: SignedBuilderRequestAuth,
}

/// beacon-APIs' `Gloas.BuilderPreferencesEntry`: one proposer's preferences
/// for one builder, as a validator client gives them to its beacon node.
///
/// Not the block-production [`BuilderEntry`], which a validator client sends
/// with `produceBlockV4`. `Debug` leaves out the URL, which may carry a
/// credential in its path, and the auth data (see [`BuilderRequestAuth`]).
#[derive(Clone, PartialEq, Eq, SszEncode, SszDecode, serde::Serialize, serde::Deserialize)]
pub struct BuilderPreferencesEntry {
    pub proposer_pubkey: BlsPubkey,
    /// The UTF-8 bytes of the URL in SSZ, the string itself in JSON.
    #[serde(with = "url_text")]
    pub url: SszList<u8, MAX_BUILDER_URL_SIZE>,
    pub auth: SignedBuilderRequestAuth,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub max_execution_payment: u64,
}

impl std::fmt::Debug for BuilderPreferencesEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuilderPreferencesEntry")
            .field("proposer_pubkey", &self.proposer_pubkey)
            .field("url_len", &self.url.len())
            .field("auth", &self.auth)
            .field("max_execution_payment", &self.max_execution_payment)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use libssz::{SszDecode as _, SszEncode as _};

    use super::*;
    use crate::beacon::containers::deneb::ExecutionPayload;
    use crate::beacon::primitives::HashTreeRoot as _;

    /// A vendored builder-specs example file (see the fixtures' README).
    macro_rules! example {
        ($path:literal) => {
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/builder_specs/",
                $path
            ))
        };
    }

    /// The object an example `.json` holds under its `value` key.
    fn example_value(json: &[u8]) -> serde_json::Value {
        let mut document: serde_json::Value = serde_json::from_slice(json).unwrap();
        document["value"].take()
    }

    #[test]
    fn the_registration_example_decodes_from_both_encodings() {
        let ssz = example!("bellatrix/signed_validator_registrations.ssz");
        let from_ssz = SignedValidatorRegistrations::from_ssz_bytes(ssz).unwrap();
        let value = example_value(example!("bellatrix/signed_validator_registrations.json"));
        let from_json: Vec<SignedValidatorRegistrationV1> =
            serde_json::from_value(value.clone()).unwrap();

        assert_eq!(from_ssz.to_vec(), from_json);
        // What this node would send a relay.
        assert_eq!(serde_json::to_value(from_ssz.to_vec()).unwrap(), value);
        assert_eq!(from_ssz.to_ssz(), ssz.to_vec());
        assert_eq!(from_json[0].message.gas_limit, 100);
        assert_eq!(from_json[0].message.timestamp, 100);
    }

    #[test]
    fn the_bid_example_decodes_from_both_encodings() {
        let ssz = example!("fulu/signed_builder_bid.ssz");
        let from_ssz = SignedBuilderBid::from_ssz_bytes(ssz).unwrap();
        let value = example_value(example!("fulu/signed_builder_bid.json"));
        assert_eq!(value["version"], "fulu");
        let from_json: SignedBuilderBid = serde_json::from_value(value["data"].clone()).unwrap();

        assert_eq!(from_ssz, from_json);
        assert_eq!(serde_json::to_value(&from_ssz).unwrap(), value["data"]);
        assert_eq!(from_ssz.to_ssz(), ssz.to_vec());
        assert_eq!(from_json.message.value, Uint256::from(1u64));
        assert_eq!(from_json.message.blob_kzg_commitments.len(), 1);
    }

    /// A block with every list populated. Empty lists with equal limits share
    /// a root, so a body with empty ones would not notice two of its fields
    /// swapping places.
    fn full_block() -> electra::BeaconBlock {
        crate::beacon::containers::json_tests::electra_block().message
    }

    #[test]
    fn a_blinded_block_has_the_full_blocks_root() {
        let block = full_block();
        let blinded = BlindedBeaconBlock::from(block.clone());
        assert_eq!(blinded.body.hash_tree_root(), block.body.hash_tree_root());
        assert_eq!(blinded.hash_tree_root(), block.hash_tree_root());
        assert_eq!(blinded.state_root, block.state_root);
    }

    #[test]
    fn from_parts_keeps_the_header_it_is_given() {
        let block = full_block();
        let other = ExecutionPayloadHeader::from(&ExecutionPayload {
            block_number: 99,
            ..block.body.execution_payload.clone()
        });
        let blinded = BlindedBeaconBlock::from_parts(block.clone(), other.clone());
        assert_eq!(blinded.body.execution_payload_header, other);
        assert_ne!(blinded.hash_tree_root(), block.hash_tree_root());
    }

    // The example's sync aggregate is mainnet-sized (`SYNC_COMMITTEE_SIZE`
    // bits), which the minimal preset's container does not decode.
    #[cfg(not(feature = "preset-minimal"))]
    #[test]
    fn the_blinded_block_example_decodes_from_both_encodings() {
        let ssz = example!("fulu/signed_blinded_beacon_block.ssz");
        let from_ssz = SignedBlindedBeaconBlock::from_ssz_bytes(ssz).unwrap();
        let value = example_value(example!("fulu/signed_blinded_beacon_block.json"));
        let from_json: SignedBlindedBeaconBlock = serde_json::from_value(value.clone()).unwrap();

        assert_eq!(from_ssz, from_json);
        assert_eq!(serde_json::to_value(&from_ssz).unwrap(), value);
        assert_eq!(from_ssz.to_ssz(), ssz.to_vec());
    }

    /// `BuilderRequestAuth`'s root, computed by hand from the SSZ rules: a
    /// two-field container whose `data` is a `ByteList[4096]` (packed into
    /// 128 chunks, merkleized, length mixed in) and whose `slot` is a
    /// `uint64`. A sign-then-verify round trip passes whatever root both
    /// sides compute; this is what pins it to the specification's.
    #[test]
    fn the_builder_request_auth_root_is_the_specifications() {
        use sha2::{Digest as _, Sha256};
        fn hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
            let mut hasher = Sha256::new();
            hasher.update(left);
            hasher.update(right);
            hasher.finalize().into()
        }
        fn merkleize(mut layer: Vec<[u8; 32]>, depth: u32) -> [u8; 32] {
            let mut zero = [0u8; 32];
            for _ in 0..depth {
                if layer.len() % 2 == 1 {
                    layer.push(zero);
                }
                layer = layer
                    .chunks(2)
                    .map(|pair| hash(&pair[0], &pair[1]))
                    .collect();
                zero = hash(&zero, &zero);
            }
            layer[0]
        }

        let data = b"builder.example.com".to_vec();
        let auth = BuilderRequestAuth {
            data: SszList::try_from(data.clone()).unwrap(),
            slot: 0x0102_0304_0506_0708,
        };

        let mut chunk = [0u8; 32];
        chunk[..data.len()].copy_from_slice(&data);
        // 4096 bytes are 128 chunks: a depth-7 tree.
        let data_root = merkleize(vec![chunk], 7);
        let mut length = [0u8; 32];
        length[..8].copy_from_slice(&(data.len() as u64).to_le_bytes());
        let data_root = hash(&data_root, &length);
        let mut slot = [0u8; 32];
        slot[..8].copy_from_slice(&auth.slot.to_le_bytes());
        let expected = hash(&data_root, &slot);

        assert_eq!(auth.hash_tree_root().0, expected);
    }

    /// The JSON forms quote integers and write bytes as `0x` hex, and the
    /// URL as its text; SSZ round-trips.
    #[test]
    fn the_gloas_builder_containers_round_trip_through_json_and_ssz() {
        let entry = BuilderEntry {
            url: SszList::try_from(b"https://b.example".to_vec()).unwrap(),
            auth: SignedBuilderRequestAuth {
                message: BuilderRequestAuth {
                    data: SszList::try_from(vec![0x12, 0x34]).unwrap(),
                    slot: 9,
                },
                signature: BlsSignature::default(),
            },
            builder_pubkeys: vec![BlsPubkey::default()].try_into().unwrap(),
            max_execution_payment: 7,
            min_bid: 5,
            builder_boost_factor: 120,
        };
        let config = BuilderConfig {
            min_bid: 10,
            builder_boost_factor: 100,
            builders: vec![entry.clone()].try_into().unwrap(),
        };
        let json = serde_json::to_value(&config).unwrap();
        assert_eq!(json["min_bid"], "10");
        assert_eq!(json["builders"][0]["url"], "https://b.example");
        assert_eq!(json["builders"][0]["auth"]["message"]["data"], "0x1234");
        assert_eq!(json["builders"][0]["auth"]["message"]["slot"], "9");
        assert_eq!(json["builders"][0]["max_execution_payment"], "7");
        let back: BuilderConfig = serde_json::from_value(json).unwrap();
        assert_eq!(back, config);
        assert_eq!(
            BuilderConfig::from_ssz_bytes(&config.to_ssz()).unwrap(),
            config
        );

        let request = BuilderPreferencesRequest {
            preferences: BuilderPreferences {
                max_execution_payment: 1_000_000_000,
            },
            auth: entry.auth.clone(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["preferences"]["max_execution_payment"], "1000000000");
        assert_eq!(json["auth"]["message"]["data"], "0x1234");
        assert_eq!(
            BuilderPreferencesRequest::from_ssz_bytes(&request.to_ssz()).unwrap(),
            request
        );
    }

    /// Neither the URL (which may carry `user:pw@`) nor the auth data (which
    /// may be a credential) reaches a `Debug` rendering.
    #[test]
    fn debug_leaves_out_urls_and_auth_data() {
        let entry = BuilderEntry {
            url: SszList::try_from(b"https://user:secret@b.example".to_vec()).unwrap(),
            auth: SignedBuilderRequestAuth {
                message: BuilderRequestAuth {
                    data: SszList::try_from(b"token-123".to_vec()).unwrap(),
                    slot: 1,
                },
                signature: BlsSignature::default(),
            },
            ..BuilderEntry::default()
        };
        let rendered = format!("{entry:?}");
        assert!(!rendered.contains("secret"), "{rendered}");
        assert!(!rendered.contains("b.example"), "{rendered}");
        assert!(!rendered.contains("token"), "{rendered}");
        assert!(rendered.contains("data_len: 9"), "{rendered}");
    }
}
