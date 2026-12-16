//! Light client data as the Beacon API serves it: the SSZ layouts of its containers in
//! each fork, and the framing of a range of updates.
//!
//! A range of updates (`/eth/v1/beacon/light_client/updates`) has no list around it in
//! SSZ and no fork in its headers, since one range can span several. Each update is a
//! chunk of its own:
//!
//! ```text
//! length       8 bytes, little-endian: 4 + the update's length
//! fork digest  4 bytes, of the epoch of the update's attested header
//! update       the update's SSZ, in the layout of its attested header's fork
//! ```
//!
//! The digests a chunk may carry come from the node's own schedule
//! ([`DigestSchedule`]): one per fork and, from fulu, one per change of the blob
//! parameters (EIP-7892), which are part of the digest there. A chunk is then checked
//! against the layout of the fork its digest names, structurally: every fixed part,
//! every offset and every bounded length.

use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::beacon::parse_u64;
use crate::harvest::{decode_hex, encode_hex};

/// The most updates one range answer carries (`MAX_REQUEST_LIGHT_CLIENT_UPDATES`).
pub const MAX_UPDATES: usize = 128;

/// The largest sync committee size a layout is built for; the presets have 32 and 512.
const MAX_SYNC_COMMITTEE_SIZE: usize = 1 << 16;

/// Beacon Chain forks in activation order.
const FORKS: &[&str] = &[
    "phase0",
    "altair",
    "bellatrix",
    "capella",
    "deneb",
    "electra",
    "fulu",
    "gloas",
];

/// The fork from which blob parameters are part of the digest.
const FIRST_BLOB_DIGEST_FORK: &str = "fulu";

const FAR_FUTURE_EPOCH: u64 = u64::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Container {
    Bootstrap,
    Update,
    FinalityUpdate,
    OptimisticUpdate,
}

/// How an SSZ light client body is checked; stored with its request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LightClientSsz {
    pub container: Container,
    /// `SYNC_COMMITTEE_SIZE` of the node's preset.
    pub sync_committee_size: usize,
    /// For a range of updates: the digests its chunks may carry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<DigestSchedule>,
}

impl LightClientSsz {
    /// Reads `SYNC_COMMITTEE_SIZE` from the node's `/eth/v1/config/spec` data.
    pub fn from_spec(container: Container, spec: &Value) -> Result<Self> {
        let size = parse_u64(&spec["SYNC_COMMITTEE_SIZE"])
            .and_then(|size| usize::try_from(size).ok())
            .context("the spec has no SYNC_COMMITTEE_SIZE")?;
        ensure!(
            (1..=MAX_SYNC_COMMITTEE_SIZE).contains(&size),
            "SYNC_COMMITTEE_SIZE {size} is out of range"
        );
        Ok(Self {
            container,
            sync_committee_size: size,
            schedule: None,
        })
    }

    pub fn with_schedule(mut self, schedule: DigestSchedule) -> Self {
        self.schedule = Some(schedule);
        self
    }
}

/// The digests of a chain's schedule, and the epoch each takes effect at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestSchedule {
    pub slots_per_epoch: u64,
    /// In epoch order; a digest holds until the next entry's epoch.
    pub digests: Vec<ScheduledDigest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledDigest {
    /// The first epoch the digest is in effect at.
    pub epoch: u64,
    pub fork: String,
    /// `0x` and 8 hex digits.
    pub digest: String,
}

/// `compute_fork_digest` (fulu's, EIP-7892): the fork data root's first four bytes and,
/// from fulu, the blob parameters in effect xored in.
pub fn fork_digest(
    version: [u8; 4],
    genesis_validators_root: &[u8; 32],
    blob_parameters: Option<(u64, u64)>,
) -> [u8; 4] {
    let mut version_chunk = [0u8; 32];
    version_chunk[..4].copy_from_slice(&version);
    let mut hasher = Sha256::new();
    hasher.update(version_chunk);
    hasher.update(genesis_validators_root);
    let mut digest: [u8; 4] = hasher.finalize()[..4].try_into().expect("four bytes");
    if let Some((epoch, max_blobs)) = blob_parameters {
        let mut hasher = Sha256::new();
        hasher.update(epoch.to_le_bytes());
        hasher.update(max_blobs.to_le_bytes());
        let mask = hasher.finalize();
        for (byte, mask) in digest.iter_mut().zip(mask) {
            *byte ^= mask;
        }
    }
    digest
}

impl DigestSchedule {
    /// The digests of the chain with this `/eth/v1/config/spec` data and genesis
    /// validators root.
    pub fn from_spec(spec: &Value, genesis_validators_root: &str) -> Result<Self> {
        let slots_per_epoch = parse_u64(&spec["SLOTS_PER_EPOCH"])
            .filter(|n| *n > 0)
            .context("the spec has no SLOTS_PER_EPOCH")?;
        let genesis_validators_root: [u8; 32] = decode_hex(genesis_validators_root)
            .and_then(|bytes| bytes.try_into().ok())
            .context("the genesis validators root is not 32 bytes of hex")?;
        // (fork, first epoch, version) of each scheduled fork, in activation order.
        let mut forks: Vec<(usize, u64, [u8; 4])> = Vec::new();
        for (index, fork) in FORKS.iter().enumerate() {
            let (version_key, epoch) = if *fork == "phase0" {
                ("GENESIS_FORK_VERSION".to_string(), Some(0))
            } else {
                let upper = fork.to_ascii_uppercase();
                (
                    format!("{upper}_FORK_VERSION"),
                    parse_u64(&spec[format!("{upper}_FORK_EPOCH")]),
                )
            };
            let version: Option<[u8; 4]> = spec[&version_key]
                .as_str()
                .and_then(decode_hex)
                .and_then(|bytes| bytes.try_into().ok());
            match (epoch, version) {
                (Some(epoch), Some(version)) if epoch != FAR_FUTURE_EPOCH => {
                    forks.push((index, epoch, version));
                }
                // A fork the node does not know, or has not scheduled.
                _ => ensure!(
                    *fork != "phase0",
                    "the spec has no usable GENESIS_FORK_VERSION"
                ),
            }
        }
        let first_blob_fork = FORKS
            .iter()
            .position(|fork| *fork == FIRST_BLOB_DIGEST_FORK)
            .expect("fulu is a fork");
        let mut blob_schedule: Vec<(u64, u64)> = spec["BLOB_SCHEDULE"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|entry| {
                Ok((
                    parse_u64(&entry["EPOCH"]).context("a BLOB_SCHEDULE entry has no EPOCH")?,
                    parse_u64(&entry["MAX_BLOBS_PER_BLOCK"])
                        .context("a BLOB_SCHEDULE entry has no MAX_BLOBS_PER_BLOCK")?,
                ))
            })
            .collect::<Result<_>>()?;
        blob_schedule.sort_unstable();
        let mut boundaries: BTreeSet<u64> = forks.iter().map(|(_, epoch, _)| *epoch).collect();
        boundaries.extend(blob_schedule.iter().map(|(epoch, _)| *epoch));

        let mut digests: Vec<ScheduledDigest> = Vec::new();
        for epoch in boundaries {
            // Forks sharing an epoch: the latest one is in effect.
            let Some((index, _, version)) = forks.iter().rev().find(|(_, from, _)| *from <= epoch)
            else {
                continue;
            };
            let blob_parameters = if *index >= first_blob_fork {
                let entry = blob_schedule.iter().rev().find(|(from, _)| *from <= epoch);
                Some(match entry {
                    Some(entry) => *entry,
                    None => (
                        parse_u64(&spec["ELECTRA_FORK_EPOCH"])
                            .context("the spec has no ELECTRA_FORK_EPOCH")?,
                        parse_u64(&spec["MAX_BLOBS_PER_BLOCK_ELECTRA"])
                            .context("the spec has no MAX_BLOBS_PER_BLOCK_ELECTRA")?,
                    ),
                })
            } else {
                None
            };
            let digest = encode_hex(&fork_digest(
                *version,
                &genesis_validators_root,
                blob_parameters,
            ));
            let fork = FORKS[*index];
            if digests
                .last()
                .is_some_and(|last| last.digest == digest && last.fork == fork)
            {
                continue;
            }
            digests.push(ScheduledDigest {
                epoch,
                fork: fork.to_string(),
                digest,
            });
        }
        Ok(Self {
            slots_per_epoch,
            digests,
        })
    }

    /// The digest in effect at `epoch`.
    pub fn at_epoch(&self, epoch: u64) -> Option<&ScheduledDigest> {
        self.digests.iter().rev().find(|d| d.epoch <= epoch)
    }

    fn named(&self, digest: &str) -> Option<&ScheduledDigest> {
        self.digests.iter().find(|d| d.digest == digest)
    }
}

/// The light client schemas, each named after the fork that introduced it: bellatrix
/// keeps altair's, fulu electra's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Schema {
    Altair,
    Capella,
    Deneb,
    Electra,
    Gloas,
}

impl Schema {
    /// `None` for phase0, which has no light client data, and for an unknown fork.
    fn of(fork: &str) -> Option<Self> {
        Some(match fork {
            "altair" | "bellatrix" => Schema::Altair,
            "capella" => Schema::Capella,
            "deneb" => Schema::Deneb,
            "electra" | "fulu" => Schema::Electra,
            "gloas" => Schema::Gloas,
            _ => return None,
        })
    }

    /// Bytes of the branches proving the current or next sync committee, and the
    /// finalized root, in the state.
    fn branches(self) -> (usize, usize) {
        let (committee, finality) = match self {
            Schema::Altair | Schema::Capella | Schema::Deneb => (5, 6),
            Schema::Electra => (6, 7),
            Schema::Gloas => (11, 9),
        };
        (committee * 32, finality * 32)
    }

    /// `LightClientHeader`: the beacon header and, from capella, what proves the
    /// execution payload (gloas proves the payload's hash instead).
    fn header(self) -> Layout {
        const BEACON_HEADER: usize = 8 + 8 + 3 * 32;
        const EXECUTION_BRANCH: usize = 4 * 32;
        match self {
            Schema::Altair => Layout::Fixed(BEACON_HEADER),
            Schema::Capella => Layout::Container(vec![
                Layout::Fixed(BEACON_HEADER),
                execution_payload_header(0),
                Layout::Fixed(EXECUTION_BRANCH),
            ]),
            // Deneb's payload header gains the two blob gas fields.
            Schema::Deneb | Schema::Electra => Layout::Container(vec![
                Layout::Fixed(BEACON_HEADER),
                execution_payload_header(2 * 8),
                Layout::Fixed(EXECUTION_BRANCH),
            ]),
            Schema::Gloas => Layout::Fixed(BEACON_HEADER + 32 + 11 * 32),
        }
    }
}

/// Capella's `ExecutionPayloadHeader`, with `extra` bytes of fields after it. Its one
/// variable field is `extra_data`.
fn execution_payload_header(extra: usize) -> Layout {
    const MAX_EXTRA_DATA_BYTES: usize = 32;
    let before_extra_data = 32 + 20 + 32 + 32 + 256 + 32 + 4 * 8;
    let after_extra_data = 4 * 32 + extra;
    Layout::Container(vec![
        Layout::Fixed(before_extra_data),
        Layout::Bytes(MAX_EXTRA_DATA_BYTES),
        Layout::Fixed(after_extra_data),
    ])
}

/// The SSZ layout of `container` in `fork`, for a sync committee of `size` seats.
/// Adjacent fixed fields are one [`Layout::Fixed`], which encodes the same.
fn layout(container: Container, fork: &str, size: usize) -> Option<Layout> {
    let schema = Schema::of(fork)?;
    let (committee_branch, finality_branch) = schema.branches();
    let sync_committee = 48 * (size + 1);
    let sync_aggregate = size.div_ceil(8) + 96;
    let signature_slot = 8;
    let header = || schema.header();
    Some(Layout::Container(match container {
        Container::Bootstrap => vec![header(), Layout::Fixed(sync_committee + committee_branch)],
        Container::Update => vec![
            header(),
            Layout::Fixed(sync_committee + committee_branch),
            header(),
            Layout::Fixed(finality_branch + sync_aggregate + signature_slot),
        ],
        Container::FinalityUpdate => vec![
            header(),
            header(),
            Layout::Fixed(finality_branch + sync_aggregate + signature_slot),
        ],
        Container::OptimisticUpdate => {
            vec![header(), Layout::Fixed(sync_aggregate + signature_slot)]
        }
    }))
}

/// As much of an SSZ type as its encoding's structure shows.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Layout {
    /// Exactly this many bytes.
    Fixed(usize),
    /// A byte list of at most this many bytes.
    Bytes(usize),
    Container(Vec<Layout>),
}

const OFFSET: usize = 4;

impl Layout {
    /// The encoded length of a fixed-size type; `None` for a variable-size one.
    fn fixed_len(&self) -> Option<usize> {
        match self {
            Layout::Fixed(len) => Some(*len),
            Layout::Bytes(_) => None,
            Layout::Container(fields) => fields
                .iter()
                .map(Layout::fixed_len)
                .try_fold(0usize, |sum, len| Some(sum + len?)),
        }
    }

    /// The bytes of each field of a container: fixed ones in place, variable ones where
    /// their offsets put them.
    fn fields<'a>(fields: &[Layout], bytes: &'a [u8]) -> Result<Vec<&'a [u8]>, String> {
        let fixed_part: usize = fields
            .iter()
            .map(|field| field.fixed_len().unwrap_or(OFFSET))
            .sum();
        if bytes.len() < fixed_part {
            return Err(format!(
                "{} bytes, shorter than the {fixed_part} of its fixed part",
                bytes.len()
            ));
        }
        let mut parts: Vec<&[u8]> = Vec::with_capacity(fields.len());
        // (field, offset) of each variable field.
        let mut offsets: Vec<(usize, usize)> = Vec::new();
        let mut at = 0;
        for (index, field) in fields.iter().enumerate() {
            match field.fixed_len() {
                Some(len) => {
                    parts.push(&bytes[at..at + len]);
                    at += len;
                }
                None => {
                    let raw: [u8; OFFSET] = bytes[at..at + OFFSET].try_into().expect("four bytes");
                    offsets.push((index, u32::from_le_bytes(raw) as usize));
                    parts.push(&[]);
                    at += OFFSET;
                }
            }
        }
        if offsets.is_empty() {
            if bytes.len() != fixed_part {
                return Err(format!(
                    "{} bytes, not the {fixed_part} of its fixed size",
                    bytes.len()
                ));
            }
            return Ok(parts);
        }
        if offsets[0].1 != fixed_part {
            return Err(format!(
                "its first offset is {}, not the {fixed_part} bytes of its fixed part",
                offsets[0].1
            ));
        }
        for (position, &(index, start)) in offsets.iter().enumerate() {
            let end = offsets.get(position + 1).map_or(bytes.len(), |next| next.1);
            if start > end || end > bytes.len() {
                return Err(format!(
                    "field {index} spans {start}..{end} of {} bytes",
                    bytes.len()
                ));
            }
            parts[index] = &bytes[start..end];
        }
        Ok(parts)
    }

    fn check(&self, bytes: &[u8]) -> Result<(), String> {
        match self {
            Layout::Fixed(len) if bytes.len() == *len => Ok(()),
            Layout::Fixed(len) => Err(format!("{} bytes, expected {len}", bytes.len())),
            Layout::Bytes(max) if bytes.len() <= *max => Ok(()),
            Layout::Bytes(max) => Err(format!("{} bytes, at most {max} allowed", bytes.len())),
            Layout::Container(fields) => {
                let parts = Self::fields(fields, bytes)?;
                for (index, (field, part)) in fields.iter().zip(parts).enumerate() {
                    field
                        .check(part)
                        .map_err(|e| format!("field {index}: {e}"))?;
                }
                Ok(())
            }
        }
    }
}

/// Checks an SSZ body that is one container of `fork`.
pub fn check_object(ssz: &LightClientSsz, fork: &str, body: &[u8]) -> Result<(), String> {
    let fork = fork.to_ascii_lowercase();
    let layout = layout(ssz.container, &fork, ssz.sync_committee_size)
        .ok_or_else(|| format!("{fork} has no light client data"))?;
    layout
        .check(body)
        .map_err(|e| format!("not a {fork} {:?}: {e}", ssz.container))
}

/// Walks the chunks of an SSZ range of updates: how many it carries, or the first thing
/// wrong with it. A body of no bytes is a range with no update.
pub fn check_chunks(ssz: &LightClientSsz, body: &[u8]) -> Result<usize, String> {
    let schedule = ssz
        .schedule
        .as_ref()
        .ok_or("the request carries no digest schedule to check its chunks with")?;
    let mut rest = body;
    let mut count = 0;
    while !rest.is_empty() {
        count += 1;
        if count > MAX_UPDATES {
            return Err(format!(
                "more than the {MAX_UPDATES} updates one answer may carry"
            ));
        }
        let Some((length, tail)) = rest.split_at_checked(8) else {
            return Err(format!(
                "chunk {count}: {} bytes left for its length",
                rest.len()
            ));
        };
        let length = u64::from_le_bytes(length.try_into().expect("eight bytes"));
        let chunk_len = usize::try_from(length)
            .ok()
            .filter(|len| *len <= tail.len())
            .ok_or_else(|| {
                format!(
                    "chunk {count}: a length of {length} with {} bytes left",
                    tail.len()
                )
            })?;
        let (chunk, tail) = tail.split_at(chunk_len);
        let Some((digest, update)) = chunk.split_at_checked(4) else {
            return Err(format!(
                "chunk {count}: a length of {length}, too short for a fork digest"
            ));
        };
        let digest = encode_hex(digest);
        let Some(scheduled) = schedule.named(&digest) else {
            return Err(format!(
                "chunk {count}: {digest} is no fork digest of the node's schedule"
            ));
        };
        let fork = scheduled.fork.as_str();
        let Some(Layout::Container(fields)) =
            layout(Container::Update, fork, ssz.sync_committee_size)
        else {
            return Err(format!(
                "chunk {count}: {digest} is {fork}'s, which has no light client data"
            ));
        };
        let describe = |e: String| format!("chunk {count}: not a {fork} update: {e}");
        let parts = Layout::fields(&fields, update).map_err(describe)?;
        for (index, (field, part)) in fields.iter().zip(&parts).enumerate() {
            field
                .check(part)
                .map_err(|e| describe(format!("field {index}: {e}")))?;
        }
        // Every layout's header starts with the beacon header, and that with its slot.
        let slot: [u8; 8] = parts[0][..8].try_into().expect("eight bytes");
        let epoch = u64::from_le_bytes(slot) / schedule.slots_per_epoch;
        let in_effect = schedule.at_epoch(epoch).map(|d| d.digest.as_str());
        if in_effect != Some(digest.as_str()) {
            return Err(format!(
                "chunk {count}: {digest}, but its attested header is at epoch {epoch}, whose \
                 digest is {}",
                in_effect.unwrap_or("none")
            ));
        }
        rest = tail;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const MAINNET_GVR: &str = "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95";

    fn mainnet_spec() -> Value {
        json!({
            "SLOTS_PER_EPOCH": "32",
            "SYNC_COMMITTEE_SIZE": "512",
            "GENESIS_FORK_VERSION": "0x00000000",
            "ALTAIR_FORK_VERSION": "0x01000000",
            "ALTAIR_FORK_EPOCH": "74240",
            "BELLATRIX_FORK_VERSION": "0x02000000",
            "BELLATRIX_FORK_EPOCH": "144896",
            "CAPELLA_FORK_VERSION": "0x03000000",
            "CAPELLA_FORK_EPOCH": "194048",
            "DENEB_FORK_VERSION": "0x04000000",
            "DENEB_FORK_EPOCH": "269568",
            "ELECTRA_FORK_VERSION": "0x05000000",
            "ELECTRA_FORK_EPOCH": "364032",
            "FULU_FORK_VERSION": "0x06000000",
            "FULU_FORK_EPOCH": "411392",
            "GLOAS_FORK_VERSION": "0x07000000",
            "GLOAS_FORK_EPOCH": FAR_FUTURE_EPOCH.to_string(),
            "MAX_BLOBS_PER_BLOCK_ELECTRA": "9",
            "BLOB_SCHEDULE": [
                {"EPOCH": "412672", "MAX_BLOBS_PER_BLOCK": "15"},
                {"EPOCH": "419072", "MAX_BLOBS_PER_BLOCK": "21"},
            ],
        })
    }

    /// The mainnet digests peers advertise, through both halves of the rule: the fork
    /// version alone before fulu, the blob parameters xored in from fulu on.
    #[test]
    fn mainnet_digests_match_the_ones_on_the_wire() {
        let schedule = DigestSchedule::from_spec(&mainnet_spec(), MAINNET_GVR).unwrap();
        for (epoch, fork, digest) in [
            (0u64, "phase0", "0xb5303f2a"),
            (364_032, "electra", "0xad532ceb"),
            (411_392, "fulu", "0xcc2c5cdb"),
            (412_672, "fulu", "0xcb0d1acc"),
            (419_072, "fulu", "0x8c9f62fe"),
        ] {
            let at = schedule.at_epoch(epoch).unwrap();
            assert_eq!(
                (at.fork.as_str(), at.digest.as_str()),
                (fork, digest),
                "{epoch}"
            );
            // A digest holds until the next boundary.
            assert_eq!(schedule.at_epoch(epoch + 1), Some(at), "{epoch}");
        }
        // One per fork up to fulu, and one per blob-parameter change after it.
        assert_eq!(schedule.digests.len(), 9);
        let epochs: Vec<u64> = schedule.digests.iter().map(|d| d.epoch).collect();
        assert!(epochs.is_sorted());
        // The legacy digest of fulu, its version's alone, is none of them.
        assert!(schedule.named("0x82fae541").is_none());
    }

    #[test]
    fn forks_sharing_an_epoch_and_unscheduled_ones_are_resolved() {
        let gvr = format!("0x{}", "11".repeat(32));
        let mut spec = mainnet_spec();
        for fork in ["ALTAIR", "BELLATRIX", "CAPELLA", "DENEB", "ELECTRA", "FULU"] {
            spec[format!("{fork}_FORK_EPOCH")] = json!("0");
        }
        spec["BLOB_SCHEDULE"] = json!([{"EPOCH": "8", "MAX_BLOBS_PER_BLOCK": "12"}]);
        let schedule = DigestSchedule::from_spec(&spec, &gvr).unwrap();
        // All of them at genesis: fulu is in effect from there, and nothing else is.
        let forks: Vec<(&str, u64)> = schedule
            .digests
            .iter()
            .map(|d| (d.fork.as_str(), d.epoch))
            .collect();
        assert_eq!(forks, [("fulu", 0), ("fulu", 8)]);
        // Without a schedule entry yet, fulu's parameters are electra's.
        let gvr_bytes: [u8; 32] = decode_hex(&gvr).unwrap().try_into().unwrap();
        let expected = fork_digest([6, 0, 0, 0], &gvr_bytes, Some((0, 9)));
        assert_eq!(schedule.digests[0].digest, encode_hex(&expected));

        spec["GENESIS_FORK_VERSION"] = Value::Null;
        assert!(DigestSchedule::from_spec(&spec, &gvr).is_err());
        assert!(DigestSchedule::from_spec(&mainnet_spec(), "0x12").is_err());
        let mut spec = mainnet_spec();
        spec["MAX_BLOBS_PER_BLOCK_ELECTRA"] = Value::Null;
        assert!(DigestSchedule::from_spec(&spec, MAINNET_GVR).is_err());
    }

    /// The smallest encoding of a layout: every variable field empty.
    fn min_len(layout: &Layout) -> usize {
        match layout {
            Layout::Fixed(len) => *len,
            Layout::Bytes(_) => 0,
            Layout::Container(fields) => fields
                .iter()
                .map(|f| f.fixed_len().unwrap_or(OFFSET + min_len(f)))
                .sum(),
        }
    }

    /// Mainnet's sizes with no extra data, computed from the specification's field
    /// lists rather than from this module's layouts.
    #[test]
    fn layouts_have_the_specifications_sizes() {
        let sizes = |fork: &str| {
            [
                Container::Bootstrap,
                Container::Update,
                Container::FinalityUpdate,
                Container::OptimisticUpdate,
            ]
            .map(|c| min_len(&layout(c, fork, 512).unwrap()))
        };
        for fork in ["altair", "bellatrix"] {
            assert_eq!(sizes(fork), [24_896, 25_368, 584, 280], "{fork}");
        }
        assert_eq!(sizes("capella"), [25_600, 26_776, 1_992, 984]);
        assert_eq!(sizes("deneb"), [25_616, 26_808, 2_024, 1_000]);
        for fork in ["electra", "fulu"] {
            assert_eq!(sizes(fork), [25_648, 26_872, 2_056, 1_000], "{fork}");
        }
        assert_eq!(sizes("gloas"), [25_472, 26_424, 1_448, 664]);
        assert!(layout(Container::Update, "phase0", 512).is_none());
        assert!(layout(Container::Update, "lean", 512).is_none());
        // A minimal-preset committee of 32.
        let minimal = layout(Container::OptimisticUpdate, "altair", 32).unwrap();
        assert_eq!(min_len(&minimal), 112 + 4 + 96 + 8);
    }

    /// Encodes a container from its fields, `None` for a fixed one.
    fn encode(fields: &[(bool, Vec<u8>)]) -> Vec<u8> {
        let fixed: usize = fields
            .iter()
            .map(|(variable, bytes)| if *variable { OFFSET } else { bytes.len() })
            .sum();
        let mut head = Vec::new();
        let mut tail = Vec::new();
        for (variable, bytes) in fields {
            if *variable {
                let offset = u32::try_from(fixed + tail.len()).unwrap();
                head.extend_from_slice(&offset.to_le_bytes());
                tail.extend_from_slice(bytes);
            } else {
                head.extend_from_slice(bytes);
            }
        }
        head.extend_from_slice(&tail);
        head
    }

    /// An electra-schema header at `slot`, its payload header with `extra` bytes of
    /// extra data.
    fn electra_header(slot: u64, extra: usize) -> Vec<u8> {
        let mut beacon = slot.to_le_bytes().to_vec();
        beacon.resize(112, 0x11);
        let payload = encode(&[
            (false, vec![0x22; 436]),
            (true, vec![0x33; extra]),
            (false, vec![0x44; 144]),
        ]);
        encode(&[(false, beacon), (true, payload), (false, vec![0x55; 128])])
    }

    /// A fulu update of a 512-seat committee, attested at `slot`.
    fn electra_update(slot: u64, extra: usize) -> Vec<u8> {
        encode(&[
            (true, electra_header(slot, extra)),
            (false, vec![0x66; 48 * 513 + 6 * 32]),
            (true, electra_header(slot - 64, 0)),
            (false, vec![0x77; 7 * 32 + 64 + 96 + 8]),
        ])
    }

    fn range_ssz() -> LightClientSsz {
        LightClientSsz::from_spec(Container::Update, &mainnet_spec())
            .unwrap()
            .with_schedule(DigestSchedule::from_spec(&mainnet_spec(), MAINNET_GVR).unwrap())
    }

    fn chunk(digest: &str, update: &[u8]) -> Vec<u8> {
        let mut out = (4 + update.len() as u64).to_le_bytes().to_vec();
        out.extend(decode_hex(digest).unwrap());
        out.extend_from_slice(update);
        out
    }

    /// A slot in fulu's second blob-parameter span, whose digest is `0x8c9f62fe`.
    const SLOT: u64 = 420_000 * 32 + 7;
    const DIGEST: &str = "0x8c9f62fe";

    #[test]
    fn well_framed_ranges_are_counted() {
        let ssz = range_ssz();
        assert_eq!(check_chunks(&ssz, b""), Ok(0));
        let one = chunk(DIGEST, &electra_update(SLOT, 13));
        assert_eq!(check_chunks(&ssz, &one), Ok(1));
        // A range across a blob-parameter change: each chunk has its own digest.
        let earlier = chunk("0xcb0d1acc", &electra_update(415_000 * 32, 0));
        let two = [earlier, one.clone()].concat();
        assert_eq!(check_chunks(&ssz, &two), Ok(2));
        assert_eq!(check_chunks(&ssz, &one.repeat(128)), Ok(128));
    }

    #[test]
    fn badly_framed_ranges_are_refused() {
        let ssz = range_ssz();
        let update = electra_update(SLOT, 0);
        let good = chunk(DIGEST, &update);
        let error = |body: &[u8]| check_chunks(&ssz, body).unwrap_err();
        // Truncated inside the length, and inside the chunk.
        assert!(error(&good[..5]).contains("5 bytes left for its length"));
        assert!(error(&good[..good.len() - 1]).contains("bytes left"));
        let mut long = good.clone();
        long[..8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(error(&long).contains("a length of 18446744073709551615"));
        let mut short = good.clone();
        short[..8].copy_from_slice(&3u64.to_le_bytes());
        assert!(error(&short).contains("too short for a fork digest"));
        // A trailing byte is a chunk whose length is cut short.
        assert!(error(&[good.clone(), vec![0]].concat()).contains("chunk 2"));
        // One more than a response may carry.
        assert!(error(&good.repeat(129)).contains("more than the 128"));

        // A digest of no fork, fulu's version digest without its blob parameters, and
        // one of another epoch.
        assert!(error(&chunk("0xdeadbeef", &update)).contains("0xdeadbeef is no fork digest"));
        assert!(error(&chunk("0x82fae541", &update)).contains("is no fork digest"));
        let wrong_epoch = error(&chunk("0xcb0d1acc", &update));
        assert!(
            wrong_epoch.contains("whose digest is 0x8c9f62fe"),
            "{wrong_epoch}"
        );
        // Phase0's digest, which no light client data has.
        assert!(error(&chunk("0xb5303f2a", &update)).contains("no light client data"));

        // A deneb-shaped update under fulu's digest: every branch is a level short.
        let deneb = encode(&[
            (true, electra_header(SLOT, 0)),
            (false, vec![0x66; 48 * 513 + 5 * 32]),
            (true, electra_header(SLOT - 64, 0)),
            (false, vec![0x77; 6 * 32 + 64 + 96 + 8]),
        ]);
        let wrong_layout = error(&chunk(DIGEST, &deneb));
        assert!(wrong_layout.contains("not a fulu update"), "{wrong_layout}");
        // Extra data past its bound.
        let bloated = error(&chunk(DIGEST, &electra_update(SLOT, 33)));
        assert!(
            bloated.contains("33 bytes, at most 32 allowed"),
            "{bloated}"
        );
    }

    #[test]
    fn single_objects_are_checked_against_the_headers_fork() {
        let mut ssz = range_ssz();
        ssz.container = Container::OptimisticUpdate;
        let update = encode(&[
            (true, electra_header(SLOT, 4)),
            (false, vec![0x77; 64 + 96 + 8]),
        ]);
        check_object(&ssz, "fulu", &update).unwrap();
        check_object(&ssz, "Electra", &update).unwrap();
        // Deneb keeps electra's optimistic update; capella's payload header is shorter.
        check_object(&ssz, "deneb", &update).unwrap();
        assert!(check_object(&ssz, "capella", &update).is_err());
        assert!(
            check_object(&ssz, "phase0", &update)
                .unwrap_err()
                .contains("phase0")
        );
        let mut moved = update.clone();
        moved[0] ^= 1;
        let error = check_object(&ssz, "fulu", &moved).unwrap_err();
        assert!(error.contains("first offset"), "{error}");
        assert!(check_object(&ssz, "fulu", &update[..100]).is_err());
        // Altair's is fixed-size: one byte more or less is wrong.
        let altair = vec![0u8; 280];
        check_object(&ssz, "altair", &altair).unwrap();
        assert!(check_object(&ssz, "altair", &altair[1..]).is_err());

        assert!(LightClientSsz::from_spec(Container::Update, &json!({})).is_err());
        let huge = json!({"SYNC_COMMITTEE_SIZE": "1000000"});
        assert!(LightClientSsz::from_spec(Container::Update, &huge).is_err());
    }
}
