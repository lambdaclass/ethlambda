//! Partial data columns: cells of a column exchanged over gossipsub's Partial
//! Message Extension, beside the whole sidecars on the same
//! `data_column_sidecar_{subnet_id}` topics (`fulu/` and
//! `gloas/partial-columns/p2p-interface.md`).
//!
//! Peers that support the extension tell each other which cells of a block's
//! column they hold and which they want ([`Parts`]), and send only the cells
//! asked for. All messages about one block share a group id ([`GroupId`]);
//! the topic names the column.
//!
//! # What this node does
//!
//! It keeps the last few blocks *open* ([`PartialColumns`]): the block's
//! commitments and the cells held so far of each column. Opening one publishes
//! a request for every cell of each custodied column. A block opens
//!
//! - in fulu, once a [`PartialDataColumnHeader`] for it is validated: one a
//!   peer pushed, the one a gossiped block or a whole sidecar implies, or the
//!   one of this node's own block;
//! - in gloas, once the block itself is imported, since its bid carries the
//!   commitments.
//!
//! Cells that arrive for an open block are verified on a blocking thread and
//! merged, and what is newly held is published again, for the peers still
//! without it. A completed column becomes a whole sidecar, which takes the
//! path of a column this node built itself
//! ([`engine_columns::publish_and_forward`]): to peers without the extension,
//! and to the chain actor.
//!
//! # Every whole column goes out in parts too
//!
//! Gossipsub neither publishes nor forwards a whole message to a peer that
//! asked for partial ones on the topic, and sends it no `IHAVE` either. So a
//! column this node accepts, builds or proposes reaches such a peer only
//! through [`on_full_columns`]. A new way to publish a whole sidecar must call
//! it as well.
//!
//! # Bounds
//!
//! A message is bounded in size before it is decoded, and one whose cells need
//! checking takes a place in a bounded queue ([`CHECK_PLACES`]) for one of a
//! few permits ([`CHECK_PERMITS`]). Without a place it is dropped: the column
//! still arrives whole, or by root. Only a block this node validated opens, so
//! what a peer names costs it nothing but the one message, bar one gloas
//! message a peer and column parked for a block not yet imported ([`Parked`]).

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher as _, RandomState};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use ethlambda_state_transition::beacon::data_columns;
use ethlambda_state_transition::beacon::gossip::partial_column::{self, PartialCells};
use ethlambda_state_transition::beacon::gossip::{
    IgnoreReason, Outcome, QueueReason, RejectReason,
};
use ethlambda_storage::Store;
use ethlambda_types::ShortRoot;
use ethlambda_types::beacon::constants::DATA_COLUMN_SIDECAR_SUBNET_COUNT;
use ethlambda_types::beacon::containers::fulu::{
    Cell, CellsBitList, PartialDataColumnHeader, PartialDataColumnPartsMetadata,
};
use ethlambda_types::beacon::containers::{
    DataColumnSidecar, SignedBeaconBlock, electra, fulu, gloas,
};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::preset::{NUMBER_OF_COLUMNS, slots_per_epoch};
use ethlambda_types::beacon::primitives::{ForkDigest, KzgCommitment, KzgProof, Root, Slot};
use ethlambda_types::time::unix_now_ms;
use libp2p::PeerId;
use libp2p::gossipsub::partial_messages::{Metadata, Partial, PartialAction, PartialError};
use libp2p::gossipsub::{IdentTopic, TopicHash};
use libssz::{SszDecode as _, SszEncode as _};
use lru::LruCache;
use spawned_concurrency::message::Message;
use spawned_concurrency::tasks::{Context, Handler};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{debug, warn};

use crate::beacon::decode::{self, TopicKind};
use crate::beacon::engine_columns::{self, BuiltHere};
use crate::beacon::verdict::{Validated, guarded};
use crate::beacon::{size_bounds, topics};
use crate::{P2PServer, metrics};

/// The label partial messages are counted and timed under, beside the topic
/// kinds' own.
pub(crate) const KIND: &str = "partial_data_column_sidecar";

/// The permit pool their checks draw from; see [`metrics::VALIDATION_POOLS`].
const POOL: &str = "partial_column";

/// The version bytes a group id starts with.
const FULU_VERSION: u8 = 0;
const GLOAS_VERSION: u8 = 1;

/// Blocks kept open at once. Cells are only exchanged around a block's own
/// slot, so this leaves room for a late block and a fork beside the current
/// one.
const OPEN_BLOCKS: NonZeroUsize = NonZeroUsize::new(4).unwrap();

/// How far behind the clock's slot a gloas block may be and still open when it
/// imports: a node catching up imports blocks nobody exchanges cells of.
const MAX_OPEN_LAG_SLOTS: u64 = 2;

/// Gloas messages parked for blocks not imported yet, one per peer and column
/// (the specification's "SHOULD queue at least one"), the oldest dropped first.
const PARKED_MESSAGES: NonZeroUsize = NonZeroUsize::new(128).unwrap();

/// Messages whose cells are checked at once.
const CHECK_PERMITS: usize = 16;

/// Messages checked or waiting to be: a supernode's 128 columns from a few
/// peers at once.
const CHECK_PLACES: usize = 512;

// A message does not name its column: the topic's subnet does, which it only
// can while each subnet carries one column.
const _: () = assert!(DATA_COLUMN_SIDECAR_SUBNET_COUNT == NUMBER_OF_COLUMNS as u64);

/// The cells held of one column, by row (the blob's position in the block).
type Cells = Vec<Option<(Cell, KzgProof)>>;

/// The column topics under `digest` partial messages are enabled on: every
/// one, and not just the custodied, since a proposer publishes them all. None
/// before fulu, which has no columns.
pub(crate) fn column_topics(fork: ForkName, digest: ForkDigest) -> Vec<IdentTopic> {
    match fork {
        ForkName::Fulu | ForkName::Gloas => (0..DATA_COLUMN_SIDECAR_SUBNET_COUNT)
            .map(|subnet| IdentTopic::new(topics::data_column_topic_name(digest, subnet)))
            .collect(),
        ForkName::Phase0
        | ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella
        | ForkName::Deneb
        | ForkName::Electra => Vec::new(),
        ForkName::Lean => {
            unreachable!("a beacon topic's fork is never Lean: it is absent from ForkName::ALL")
        }
    }
}

/// What a group id names: the block, in the container its version byte says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupId {
    Fulu { root: Root },
    Gloas { root: Root, slot: Slot },
}

impl GroupId {
    /// Decodes a group id seen on a topic of `fork`. A version the fork does
    /// not use is ignored, as the specification asks of unknown ones.
    fn parse(bytes: &[u8], fork: ForkName) -> Result<Self, Outcome> {
        const UNDECODABLE: Outcome = Outcome::Reject(RejectReason::Decode);
        let (&version, id) = bytes.split_first().ok_or(UNDECODABLE)?;
        match (version, fork) {
            (FULU_VERSION, ForkName::Fulu) => fulu::PartialDataColumnGroupID::from_ssz_bytes(id)
                .map(|id| Self::Fulu {
                    root: id.beacon_block_root,
                })
                .map_err(|_| UNDECODABLE),
            (GLOAS_VERSION, ForkName::Gloas) => gloas::PartialDataColumnGroupID::from_ssz_bytes(id)
                .map(|id| Self::Gloas {
                    root: id.beacon_block_root,
                    slot: id.slot,
                })
                .map_err(|_| UNDECODABLE),
            _ => Err(Outcome::Ignore(IgnoreReason::UnsupportedFork)),
        }
    }

    fn encode(self) -> Vec<u8> {
        let (version, id) = match self {
            Self::Fulu { root } => (
                FULU_VERSION,
                fulu::PartialDataColumnGroupID {
                    beacon_block_root: root,
                }
                .to_ssz(),
            ),
            Self::Gloas { root, slot } => (
                GLOAS_VERSION,
                gloas::PartialDataColumnGroupID {
                    beacon_block_root: root,
                    slot,
                }
                .to_ssz(),
            ),
        };
        [vec![version], id].concat()
    }

    fn root(self) -> Root {
        match self {
            Self::Fulu { root } | Self::Gloas { root, .. } => root,
        }
    }
}

/// What every partial message about one block shares.
#[derive(Debug)]
pub(crate) struct Block {
    group: GroupId,
    slot: Slot,
    commitments: Vec<KzgCommitment>,
    /// Fulu only: a gloas peer takes the commitments from the block.
    push: Option<HeaderPush>,
}

/// A fulu block's header, sent to each peer that may not have it yet.
#[derive(Debug)]
struct HeaderPush {
    header: PartialDataColumnHeader,
    /// The header-only message, encoded once for every peer and column.
    message: Vec<u8>,
    /// The peers known to have the header: it was sent to them on one of the
    /// block's columns, or they sent a message about the block, for which they
    /// needed it.
    known_by: Mutex<HashSet<PeerId>>,
}

impl HeaderPush {
    /// Notes that `peer` has the header. `true` if it was not known to.
    fn mark(&self, peer: PeerId) -> bool {
        // Nothing panics while holding the lock.
        let mut known_by = self.known_by.lock().unwrap_or_else(PoisonError::into_inner);
        known_by.insert(peer)
    }
}

impl Block {
    fn fulu(root: Root, header: PartialDataColumnHeader) -> Self {
        let message = fulu::PartialDataColumnSidecar {
            cells_present_bitmap: bitmap(header.kzg_commitments.len(), |_| false),
            partial_column: Default::default(),
            kzg_proofs: Default::default(),
            header: vec![header.clone()].try_into().expect("one header fits"),
        }
        .to_ssz();
        Self {
            group: GroupId::Fulu { root },
            slot: header.signed_block_header.message.slot,
            commitments: header.kzg_commitments.to_vec(),
            push: Some(HeaderPush {
                header,
                message,
                known_by: Mutex::default(),
            }),
        }
    }

    fn gloas(root: Root, slot: Slot, commitments: Vec<KzgCommitment>) -> Self {
        Self {
            group: GroupId::Gloas { root, slot },
            slot,
            commitments,
            push: None,
        }
    }

    fn header(&self) -> Option<&PartialDataColumnHeader> {
        self.push.as_ref().map(|push| &push.header)
    }

    fn mark_known_by(&self, peer: PeerId) {
        if let Some(push) = &self.push {
            push.mark(peer);
        }
    }

    /// The message carrying `rows` of `cells`, all held.
    fn cells_message(&self, cells: &Cells, rows: &[usize]) -> Vec<u8> {
        const FITS: &str = "no more cells than the block has commitments";
        let (column, proofs): (Vec<Cell>, Vec<KzgProof>) =
            rows.iter().filter_map(|&row| cells[row].clone()).unzip();
        let present = bitmap(cells.len(), |row| rows.contains(&row));
        match self.group {
            GroupId::Fulu { .. } => fulu::PartialDataColumnSidecar {
                cells_present_bitmap: present,
                partial_column: column.try_into().expect(FITS),
                kzg_proofs: proofs.try_into().expect(FITS),
                header: Default::default(),
            }
            .to_ssz(),
            GroupId::Gloas { .. } => gloas::PartialDataColumnSidecar {
                cells_present_bitmap: (0..cells.len())
                    .map(|row| present.get(row) == Some(true))
                    .collect::<Vec<_>>()
                    .try_into()
                    .expect(FITS),
                partial_column: column.try_into().expect(FITS),
                kzg_proofs: proofs.try_into().expect(FITS),
            }
            .to_ssz(),
        }
    }

    /// The whole sidecar of column `index`, or `None` while a cell is missing.
    fn whole_sidecar(&self, index: u64, cells: &Cells) -> Option<DataColumnSidecar> {
        const FITS: &str = "no more cells than the block has commitments";
        let cells: Option<Vec<(Cell, KzgProof)>> = cells.iter().cloned().collect();
        let (column, proofs): (Vec<Cell>, Vec<KzgProof>) = cells?.into_iter().unzip();
        Some(match (self.group, self.header()) {
            (GroupId::Gloas { root, slot }, _) => {
                DataColumnSidecar::Gloas(gloas::DataColumnSidecar {
                    index,
                    column: column.try_into().expect(FITS),
                    kzg_proofs: proofs.try_into().expect(FITS),
                    slot,
                    beacon_block_root: root,
                })
            }
            (GroupId::Fulu { .. }, header) => {
                let header = header?.clone();
                DataColumnSidecar::Fulu(fulu::DataColumnSidecar {
                    index,
                    column: column.try_into().expect(FITS),
                    kzg_commitments: header.kzg_commitments,
                    kzg_proofs: proofs.try_into().expect(FITS),
                    signed_block_header: header.signed_block_header,
                    kzg_commitments_inclusion_proof: header.kzg_commitments_inclusion_proof,
                })
            }
        })
    }
}

/// A bitmap of `len` rows, no more than a block has commitments.
fn bitmap(len: usize, bit: impl FnMut(usize) -> bool) -> CellsBitList {
    (0..len)
        .map(bit)
        .collect::<Vec<_>>()
        .try_into()
        .expect("no more rows than a block has commitments")
}

/// The parts metadata of one group and column: which cells a side holds and
/// which it wants. Both forks' containers encode alike (gloas's differs in how
/// it merkleizes, which nothing here does), so fulu's serves both.
///
/// Requests only ever grow: gossipsub compares the metadata of successive
/// publishes and takes a cleared bit for new information. A set bit therefore
/// means "wanted if not available", and this node sets them all.
#[derive(Debug, Clone, Default)]
struct Parts {
    /// `None` for a peer sent the header alone, whose metadata is unknown.
    known: Option<PartialDataColumnPartsMetadata>,
    /// `known`, encoded. Empty while it is `None`.
    encoded: Vec<u8>,
}

impl From<PartialDataColumnPartsMetadata> for Parts {
    fn from(parts: PartialDataColumnPartsMetadata) -> Self {
        Self {
            encoded: parts.to_ssz(),
            known: Some(parts),
        }
    }
}

impl Parts {
    /// Adds what `other` holds and wants. `true` if that changed anything.
    fn merge(&mut self, other: PartialDataColumnPartsMetadata) -> Result<bool, PartialError> {
        let Some(known) = &self.known else {
            *self = other.into();
            return Ok(true);
        };
        let rows = known.available.len();
        if [&known.requests, &other.available, &other.requests]
            .iter()
            .any(|bits| bits.len() != rows)
        {
            return Err(PartialError::OutOfRange);
        }
        let union = |a: &CellsBitList, b: &CellsBitList| {
            bitmap(rows, |row| {
                a.get(row) == Some(true) || b.get(row) == Some(true)
            })
        };
        let merged = PartialDataColumnPartsMetadata {
            available: union(&known.available, &other.available),
            requests: union(&known.requests, &other.requests),
        };
        if merged == *known {
            return Ok(false);
        }
        *self = merged.into();
        Ok(true)
    }
}

impl Metadata for Parts {
    fn as_slice(&self) -> &[u8] {
        &self.encoded
    }

    fn update(&mut self, data: &[u8]) -> Result<bool, PartialError> {
        let received = PartialDataColumnPartsMetadata::from_ssz_bytes(data)
            .map_err(|_| PartialError::InvalidFormat)?;
        self.merge(received)
    }
}

/// One column of an open block as it is published: what gossipsub answers
/// peers from while it caches it.
#[derive(Debug)]
pub struct OutgoingPartial {
    block: Arc<Block>,
    cells: Arc<Cells>,
    parts: Parts,
}

impl OutgoingPartial {
    fn new(block: Arc<Block>, cells: Arc<Cells>) -> Self {
        let parts = PartialDataColumnPartsMetadata {
            available: bitmap(cells.len(), |row| cells[row].is_some()),
            requests: bitmap(cells.len(), |_| true),
        }
        .into();
        Self {
            block,
            cells,
            parts,
        }
    }
}

impl Partial for OutgoingPartial {
    fn group_id(&self) -> Vec<u8> {
        self.block.group.encode()
    }

    fn metadata(&self) -> Box<dyn Metadata> {
        Box::new(self.parts.clone())
    }

    /// `need` decides whether a received message reaches this actor at all, so
    /// it is `true` whenever the peer's metadata does not say what the message
    /// holds.
    fn partial_action_from_metadata(
        &self,
        peer: PeerId,
        metadata: Option<&[u8]>,
    ) -> Result<PartialAction, PartialError> {
        let Some(metadata) = metadata.filter(|metadata| !metadata.is_empty()) else {
            let push = self.block.push.as_ref().filter(|_| metadata.is_none());
            let send = push.filter(|push| push.mark(peer)).map(|push| {
                let unknown: Box<dyn Metadata> = Box::new(Parts::default());
                (push.message.clone(), unknown)
            });
            return Ok(PartialAction { need: true, send });
        };
        self.block.mark_known_by(peer);
        let theirs = PartialDataColumnPartsMetadata::from_ssz_bytes(metadata)
            .map_err(|_| PartialError::InvalidFormat)?;
        let rows = self.cells.len();
        if theirs.available.len() != rows || theirs.requests.len() != rows {
            return Err(PartialError::InvalidFormat);
        }
        let has = |row| theirs.available.get(row) == Some(true);
        let wants = |row| theirs.requests.get(row) == Some(true);
        let need = (0..rows).any(|row| has(row) && self.cells[row].is_none());
        let sent: Vec<usize> = (0..rows)
            .filter(|&row| wants(row) && !has(row) && self.cells[row].is_some())
            .collect();
        let send = (!sent.is_empty()).then(|| {
            let after: Box<dyn Metadata> = Box::new(Parts::from(PartialDataColumnPartsMetadata {
                available: bitmap(rows, |row| has(row) || sent.contains(&row)),
                requests: theirs.requests.clone(),
            }));
            (self.block.cells_message(&self.cells, &sent), after)
        });
        Ok(PartialAction { need, send })
    }
}

/// A block whose cells this node exchanges.
struct OpenBlock {
    block: Arc<Block>,
    /// By column index. Shared with the publishes gossipsub caches.
    columns: HashMap<u64, Arc<Cells>>,
    /// The cells being verified now, by a keyed hash of their position and
    /// bytes. Every mesh peer answers one request, so the same cells arrive
    /// several times within the time the first copy takes to verify.
    verifying: HashSet<u64>,
}

impl OpenBlock {
    /// The cells held of `column`: none of them, for a column not heard of.
    fn cells(&self, column: u64) -> Arc<Cells> {
        self.columns
            .get(&column)
            .cloned()
            .unwrap_or_else(|| Arc::new(vec![None; self.block.commitments.len()]))
    }
}

/// A gloas message about a block not imported yet, kept as it arrived.
struct Parked {
    root: Root,
    topic: TopicHash,
    group_id: Vec<u8>,
    body: Vec<u8>,
}

/// A fulu header being validated, and the peers that sent it.
struct PendingHeader {
    header: PartialDataColumnHeader,
    senders: Vec<PeerId>,
}

/// This node's partial column state. See the module docs.
pub(crate) struct PartialColumns {
    open: LruCache<Root, OpenBlock>,
    parked: LruCache<(PeerId, u64), Parked>,
    /// Bounded by [`CHECK_PLACES`], as each belongs to a message holding one.
    headers: Vec<PendingHeader>,
    hasher: RandomState,
    places: Arc<Semaphore>,
    permits: Arc<Semaphore>,
}

impl Default for PartialColumns {
    fn default() -> Self {
        Self {
            open: LruCache::new(OPEN_BLOCKS),
            parked: LruCache::new(PARKED_MESSAGES),
            headers: Vec::new(),
            hasher: RandomState::new(),
            places: Arc::new(Semaphore::new(CHECK_PLACES)),
            permits: Arc::new(Semaphore::new(CHECK_PERMITS)),
        }
    }
}

impl PartialColumns {
    /// Drops the cells of `cells` already held, or being verified in another
    /// message, and marks the rest as being verified: returns their marks, for
    /// [`conclude`] to clear.
    fn claim(&mut self, root: &Root, column: u64, cells: &mut PartialCells) -> Vec<u64> {
        let Some(open) = self.open.get_mut(root) else {
            return Vec::new();
        };
        let held = open.cells(column);
        let mut marks = Vec::new();
        cells.retain(|row, cell, proof| {
            if matches!(held.get(row), Some(Some((ours, its_proof))) if ours == cell && its_proof == proof)
            {
                return false;
            }
            let mark = self.hasher.hash_one((column, row, &cell[..], proof));
            let new = open.verifying.insert(mark);
            if new {
                marks.push(mark);
            }
            new
        });
        marks
    }
}

/// What a message's cells are checked against.
enum Against {
    /// An open block.
    Open(Arc<Block>),
    /// The header beside them, to be validated first.
    Header(Box<PartialDataColumnHeader>),
}

/// One message whose cells, header or both need a blocking thread.
struct Check {
    peer: PeerId,
    topic: TopicHash,
    received_at: Instant,
    root: Root,
    column: u64,
    cells: PartialCells,
    marks: Vec<u64>,
    against: Against,
    _place: OwnedSemaphorePermit,
}

impl Check {
    /// The verdict on the message, and whether its new header is valid, which
    /// it can be although the cells beside it are not.
    fn run(&self, store: &Store) -> (Outcome, bool) {
        let (commitments, new_header) = match &self.against {
            Against::Open(block) => (&block.commitments[..], false),
            Against::Header(header) => {
                let outcome = guarded(|| partial_column::header_stateful_checks(store, header));
                if outcome != Outcome::Accept || self.cells.is_empty() {
                    return (outcome, outcome == Outcome::Accept);
                }
                let slot = header.signed_block_header.message.slot;
                if let Err(outcome) = partial_column::check_context(
                    store,
                    slot,
                    &header.kzg_commitments,
                    &self.cells,
                    unix_now_ms(),
                ) {
                    return (outcome, true);
                }
                (&header.kzg_commitments[..], true)
            }
        };
        let outcome = guarded(|| {
            if partial_column::cells_verify(self.column, commitments, &self.cells) {
                Outcome::Accept
            } else {
                Outcome::Reject(RejectReason::Kzg)
            }
        });
        (outcome, new_header)
    }
}

/// A [`Check`] that ran, back at the actor.
pub(crate) struct Checked {
    check: Check,
    outcome: Outcome,
    header_valid: bool,
}

impl Message for Checked {
    type Result = ();
}

impl Handler<Checked> for P2PServer {
    async fn handle(&mut self, msg: Checked, _ctx: &Context<Self>) {
        conclude(self, msg);
    }
}

/// The header of a fulu block gossip accepted, built on a blocking thread.
pub(crate) struct HeaderBuilt {
    root: Root,
    header: PartialDataColumnHeader,
}

impl Message for HeaderBuilt {
    type Result = ();
}

impl Handler<HeaderBuilt> for P2PServer {
    async fn handle(&mut self, msg: HeaderBuilt, _ctx: &Context<Self>) {
        open(self, Block::fulu(msg.root, msg.header));
    }
}

/// Take a partial message `peer` sent on `topic`. Gossipsub answers what the
/// peer asked for on its own, from what this node last published; what is left
/// is to check the cells and the header it sent, if any.
pub(crate) fn handle_message(
    server: &mut P2PServer,
    ctx: &Context<P2PServer>,
    peer: PeerId,
    topic: TopicHash,
    group_id: Vec<u8>,
    body: Option<Vec<u8>>,
) {
    let received_at = Instant::now();
    match triage(server, peer, &topic, group_id, body, received_at) {
        Ok(Some(check)) => spawn(server, ctx, check),
        Ok(None) => {}
        Err(outcome) => report(server, peer, &topic, received_at, outcome),
    }
}

/// Everything about a message that needs no blocking thread: a verdict
/// already, or the [`Check`] left to run. `Ok(None)` for one that carried no
/// data.
fn triage(
    server: &mut P2PServer,
    peer: PeerId,
    topic: &TopicHash,
    group_id: Vec<u8>,
    body: Option<Vec<u8>>,
    received_at: Instant,
) -> Result<Option<Check>, Outcome> {
    const MALFORMED: Outcome = Outcome::Reject(RejectReason::Malformed);
    let Some(wire) = server.wire.beacon().filter(|wire| wire.partial_columns) else {
        return Ok(None);
    };
    let Some((digest, TopicKind::DataColumn { subnet_id: column })) =
        decode::parse_topic(topic.as_str(), &wire.config)
    else {
        return Err(MALFORMED);
    };
    let fork = wire.schedule.fork_for_digest(digest).ok_or(MALFORMED)?;
    let group = GroupId::parse(&group_id, fork)?;
    let root = group.root();
    let custodied = wire.custody_columns.contains(&column);

    let block = server
        .partial_columns
        .open
        .get(&root)
        .map(|open| open.block.clone());
    if let Some(block) = &block {
        block.mark_known_by(peer);
    }
    let Some(body) = body else {
        // Gossipsub had nothing cached to answer the peer from, or the peer
        // holds cells this node lacks. Publishing the column again serves the
        // one and asks for the other, and sends nothing to a peer that has
        // heard it.
        if block.is_some() {
            publish_column(server, &root, column);
        }
        return Ok(None);
    };
    if body.len() > size_bounds::max_partial_data_column_sidecar_size(fork, &wire.config) {
        return Err(Outcome::Reject(RejectReason::Oversized));
    }
    // The digest a message about `slot` belongs under, as for a whole sidecar.
    let digest_matches = |slot| {
        (wire.digest_for_slot(slot) == digest)
            .then_some(())
            .ok_or(MALFORMED)
    };
    let place = server
        .partial_columns
        .places
        .clone()
        .try_acquire_owned()
        .map_err(|_| Outcome::Ignore(IgnoreReason::Overloaded))?;

    let undecodable = |_| Outcome::Reject(RejectReason::Decode);
    let mut new_header = None;
    let mut cells = match group {
        GroupId::Fulu { .. } => {
            let mut sidecar =
                fulu::PartialDataColumnSidecar::from_ssz_bytes(&body).map_err(undecodable)?;
            let known = block.as_ref().and_then(|block| block.header());
            let cells =
                partial_column::cheap_checks(known, &server.store, &sidecar, root, unix_now_ms())?;
            if known.is_none() {
                new_header = std::mem::take(&mut sidecar.header).into_iter().next();
            }
            cells
        }
        GroupId::Gloas { slot, .. } => {
            let sidecar =
                gloas::PartialDataColumnSidecar::from_ssz_bytes(&body).map_err(undecodable)?;
            let cells = partial_column::cheap_checks_gloas(&sidecar)?;
            digest_matches(slot)?;
            let Some(block) = &block else {
                if custodied {
                    let topic = topic.clone();
                    let parked = Parked {
                        root,
                        topic,
                        group_id,
                        body,
                    };
                    server.partial_columns.parked.put((peer, column), parked);
                }
                return Err(Outcome::Queue(QueueReason::BlockUnknown));
            };
            partial_column::check_context_gloas(slot, block.slot, &block.commitments, &cells)?;
            cells
        }
    };
    // Nothing keeps a column this node does not custody.
    if !custodied {
        cells = PartialCells::default();
    }

    let against = match (new_header, block) {
        (Some(header), _) => {
            digest_matches(header.signed_block_header.message.slot)?;
            // The mesh pushes one header all at once. Only identical copies
            // wait on each other: a forged one shares the root.
            let headers = &mut server.partial_columns.headers;
            if let Some(pending) = headers.iter_mut().find(|other| other.header == header) {
                pending.senders.push(peer);
                return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
            }
            headers.push(PendingHeader {
                header: header.clone(),
                senders: vec![peer],
            });
            Against::Header(Box::new(header))
        }
        (None, Some(block)) => Against::Open(block),
        // `cheap_checks` answered for it.
        (None, None) => return Err(Outcome::Ignore(IgnoreReason::HeaderUnseen)),
    };
    let marks = server.partial_columns.claim(&root, column, &mut cells);
    if cells.is_empty() && matches!(against, Against::Open(_)) {
        return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
    }
    Ok(Some(Check {
        peer,
        topic: topic.clone(),
        received_at,
        root,
        column,
        cells,
        marks,
        against,
        _place: place,
    }))
}

/// Run `check` on a blocking thread once a permit is free. Gossipsub holds no
/// message for its verdict, so it may wait, and its place bounds how many do.
fn spawn(server: &P2PServer, ctx: &Context<P2PServer>, check: Check) {
    let permits = server.partial_columns.permits.clone();
    let store = server.store.clone();
    let actor = ctx.actor_ref();
    tokio::spawn(async move {
        let Ok(permit) = permits.acquire_owned().await else {
            return;
        };
        let in_use = metrics::PoolInUse::new(POOL);
        let task = metrics::BlockingTask::new(KIND);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _in_use = in_use;
            let _run = task.start();
            let (outcome, header_valid) = check.run(&store);
            let _ = actor
                .send(Checked {
                    check,
                    outcome,
                    header_valid,
                })
                .inspect_err(|_| warn!("P2P actor stopped before a partial column was checked"));
        });
    });
}

/// Act on a message's verdict: open the block a valid header names, keep valid
/// cells, and hold the sender to an invalid message.
fn conclude(server: &mut P2PServer, checked: Checked) {
    let Checked {
        check,
        outcome,
        header_valid,
    } = checked;
    match check.against {
        Against::Header(header) => {
            let headers = &mut server.partial_columns.headers;
            let pending = headers
                .iter()
                .position(|pending| pending.header == *header)
                .map(|index| headers.swap_remove(index));
            if header_valid {
                let block = Block::fulu(check.root, *header);
                for peer in pending.into_iter().flat_map(|pending| pending.senders) {
                    block.mark_known_by(peer);
                }
                open(server, block);
            }
        }
        Against::Open(_) => {
            if let Some(open) = server.partial_columns.open.get_mut(&check.root) {
                for mark in &check.marks {
                    open.verifying.remove(mark);
                }
            }
        }
    }
    if outcome == Outcome::Accept && !check.cells.is_empty() {
        add_cells(server, &check.root, check.column, check.cells);
    }
    report(server, check.peer, &check.topic, check.received_at, outcome);
}

/// Count a message's verdict, and hold `peer` to one that was invalid.
fn report(
    server: &P2PServer,
    peer: PeerId,
    topic: &TopicHash,
    received_at: Instant,
    outcome: Outcome,
) {
    let (outcome_label, reason) = outcome.labels();
    metrics::observe_beacon_gossip_verdict(KIND, outcome_label, reason, received_at.elapsed());
    if let Outcome::Reject(_) = outcome {
        debug!(%peer, %topic, reason, "Rejected a partial data column message");
        server
            .swarm_handle
            .report_invalid_partial(peer, topic.clone());
    }
}

/// Keep verified `cells` of a custodied column, and pass on what they add: the
/// whole sidecar when they complete it, the column as it now stands otherwise.
fn add_cells(server: &mut P2PServer, root: &Root, column: u64, cells: PartialCells) {
    let Some(open) = server.partial_columns.open.get_mut(root) else {
        return;
    };
    let mut held = open.cells(column);
    if held.iter().all(Option::is_some) {
        return;
    }
    let rows = Arc::make_mut(&mut held);
    let received = cells.cells.into_iter().zip(cells.proofs);
    for (row, cell) in cells.rows.into_iter().zip(received) {
        rows[row] = Some(cell);
    }
    open.columns.insert(column, held.clone());
    match open.block.whole_sidecar(column, &held) {
        // Publishes the column's cells too.
        Some(sidecar) => {
            engine_columns::publish_and_forward(server, vec![sidecar], BuiltHere::PartialMessages)
        }
        None => publish_column(server, root, column),
    }
}

/// Start exchanging `block`'s cells: ask for all of every custodied column's.
fn open(server: &mut P2PServer, block: Block) {
    let root = block.group.root();
    if insert(server, block) {
        for column in custody_columns(server) {
            publish_column(server, &root, column);
        }
    }
}

/// Keep `block` open, publishing nothing. `false` when there is nothing to do
/// for it: it is open already, or has no blobs.
fn insert(server: &mut P2PServer, block: Block) -> bool {
    let root = block.group.root();
    let enabled = is_enabled(server);
    let state = &mut server.partial_columns;
    if !enabled || block.commitments.is_empty() || state.open.contains(&root) {
        return false;
    }
    debug!(
        slot = block.slot,
        block_root = %ShortRoot(&root.0),
        blobs = block.commitments.len(),
        "Exchanging partial data columns of a block"
    );
    let open = OpenBlock {
        block: Arc::new(block),
        columns: HashMap::new(),
        verifying: HashSet::new(),
    };
    state.open.put(root, open);
    true
}

/// Whether this node exchanges partial messages at all
/// ([`BeaconWire::partial_columns`](crate::beacon::BeaconWire)).
fn is_enabled(server: &P2PServer) -> bool {
    server
        .wire
        .beacon()
        .is_some_and(|wire| wire.partial_columns)
}

fn custody_columns(server: &P2PServer) -> Vec<u64> {
    server
        .wire
        .beacon()
        .map(|wire| wire.custody_columns.clone())
        .unwrap_or_default()
}

/// Publish what is held of an open block's `column`, and a request for the
/// rest. Nothing goes to a peer that has heard all of it.
fn publish_column(server: &P2PServer, root: &Root, column: u64) {
    if let Some(open) = server.partial_columns.open.peek(root) {
        let outgoing = OutgoingPartial::new(open.block.clone(), open.cells(column));
        publish(server, column, outgoing);
    }
}

fn publish(server: &P2PServer, column: u64, outgoing: OutgoingPartial) {
    let slot = outgoing.block.slot;
    let digest = server
        .wire
        .beacon()
        .and_then(|wire| wire.publish_digest(slot));
    if let Some(digest) = digest {
        let topic = IdentTopic::new(topics::data_column_topic_name(digest, column));
        server.swarm_handle.publish_partial(topic, outgoing);
    }
}

/// Offer whole columns this node accepted or built to the peers that take
/// partial messages, which gossipsub sends no whole ones (see the module
/// docs), and open their blocks if they are not yet.
pub(crate) fn on_full_columns(server: &mut P2PServer, sidecars: &[DataColumnSidecar]) {
    if !is_enabled(server) {
        return;
    }
    let mut touched: Vec<(Root, u64)> = Vec::new();
    let mut opened: Vec<Root> = Vec::new();
    for sidecar in sidecars {
        let (root, column) = (sidecar.block_root(), sidecar.index());
        let cells = |cells: &[Cell], proofs: &[KzgProof]| -> Cells {
            let pairs = cells.iter().cloned().zip(proofs.iter().copied());
            pairs.map(Some).collect()
        };
        let cells = match sidecar {
            DataColumnSidecar::Fulu(sidecar) => cells(&sidecar.column, &sidecar.kzg_proofs),
            DataColumnSidecar::Gloas(sidecar) => cells(&sidecar.column, &sidecar.kzg_proofs),
        };
        if !server.partial_columns.open.contains(&root) {
            let block = match sidecar {
                DataColumnSidecar::Fulu(sidecar) => {
                    let header = PartialDataColumnHeader {
                        kzg_commitments: sidecar.kzg_commitments.clone(),
                        signed_block_header: sidecar.signed_block_header.clone(),
                        kzg_commitments_inclusion_proof: sidecar
                            .kzg_commitments_inclusion_proof
                            .clone(),
                    };
                    Block::fulu(root, header)
                }
                DataColumnSidecar::Gloas(sidecar) => {
                    match partial_column::gloas_block_commitments(&server.store, &root) {
                        Ok((slot, commitments)) => Block::gloas(root, slot, commitments),
                        // This node's own envelope, published ahead of its
                        // block's import. The columns go out as they are, and
                        // the block opens once it is imported.
                        Err(_) => {
                            let block = Block::gloas(root, sidecar.slot, Vec::new());
                            let outgoing = OutgoingPartial::new(Arc::new(block), Arc::new(cells));
                            publish(server, column, outgoing);
                            continue;
                        }
                    }
                }
            };
            if insert(server, block) {
                opened.push(root);
            }
        }
        let open = server.partial_columns.open.get_mut(&root);
        if let Some(open) = open.filter(|open| open.block.commitments.len() == cells.len()) {
            open.columns.insert(column, Arc::new(cells));
            touched.push((root, column));
        }
    }
    for root in opened {
        for column in custody_columns(server) {
            if !touched.contains(&(root, column)) {
                touched.push((root, column));
            }
        }
    }
    for (root, column) in touched {
        publish_column(server, &root, column);
    }
}

/// Open the gloas block at `root`, whose post-state just became ready, and
/// take up the messages parked for it. A fulu block opens from its header,
/// long before: it only imports once its columns are here.
pub(crate) fn on_block_ready(server: &mut P2PServer, ctx: &Context<P2PServer>, root: Root) {
    if !is_enabled(server) || !is_recent_gloas_block(server, &root) {
        return;
    }
    let Ok((slot, commitments)) = partial_column::gloas_block_commitments(&server.store, &root)
    else {
        return;
    };
    open(server, Block::gloas(root, slot, commitments));
    let parked = &mut server.partial_columns.parked;
    let ready: Vec<(PeerId, u64)> = parked
        .iter()
        .filter(|(_, message)| message.root == root)
        .map(|(key, _)| *key)
        .collect();
    let ready: Vec<(PeerId, Parked)> = ready
        .into_iter()
        .filter_map(|key| Some((key.0, parked.pop(&key)?)))
        .collect();
    for (peer, message) in ready {
        handle_message(
            server,
            ctx,
            peer,
            message.topic,
            message.group_id,
            Some(message.body),
        );
    }
}

/// Whether the stored block at `root` is a gloas one from around now. Reads
/// its slot alone, so a syncing node decodes no block for this.
fn is_recent_gloas_block(server: &P2PServer, root: &Root) -> bool {
    let Some(wire) = server.wire.beacon() else {
        return false;
    };
    let Ok(Some(slot)) = server.store.stored_block_slot(root) else {
        return false;
    };
    let epoch = slot / slots_per_epoch();
    wire.wall_slot().saturating_sub(slot) <= MAX_OPEN_LAG_SLOTS
        && wire.config.fork_at_epoch(epoch).has_payload_envelopes()
}

/// The fulu block to open for a gossip verdict: a copy of the accepted block,
/// unless it is open or has no blobs. A gloas block opens once imported
/// ([`on_block_ready`]).
pub(crate) fn block_to_open(
    server: &P2PServer,
    outcome: Outcome,
    object: &Validated,
) -> Option<(Root, electra::SignedBeaconBlock)> {
    let Validated::Block {
        block,
        block_root: Some(root),
    } = object
    else {
        return None;
    };
    let SignedBeaconBlock::Fulu(block) = &**block else {
        return None;
    };
    let opens = outcome == Outcome::Accept
        && is_enabled(server)
        && !block.message.body.blob_kzg_commitments.is_empty()
        && !server.partial_columns.open.contains(root);
    opens.then(|| (*root, block.clone()))
}

/// Open `block` once a blocking thread has built its header, which hashes the
/// whole body.
pub(crate) fn open_fulu_block(
    ctx: &Context<P2PServer>,
    root: Root,
    block: electra::SignedBeaconBlock,
) {
    let actor = ctx.actor_ref();
    tokio::task::spawn_blocking(move || {
        let header = data_columns::partial_data_column_header(&block);
        let _ = actor
            .send(HeaderBuilt { root, header })
            .inspect_err(|_| warn!("P2P actor stopped before a partial column header was built"));
    });
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ethlambda_types::beacon::config::Config;
    use futures::StreamExt as _;
    use libp2p::multiaddr::Protocol;
    use libp2p::swarm::SwarmEvent;
    use spawned_concurrency::tasks::{ActorStart as _, spawn_listener};
    use tokio::sync::mpsc::UnboundedReceiver;

    use super::*;
    use crate::beacon::column_checks::tests::stored_gloas_block_and_sidecars;
    use crate::beacon::fork_schedule::ForkSchedule;
    use crate::swarm_adapter::{SwarmCommand, SwarmHandle, start_swarm_adapter};
    use crate::test_support::{
        RecordingChain, beacon_test_swarm_config, scheduled_beacon_server,
        unconnected_beacon_server, valid_shaped_sidecar,
    };
    use crate::{BehaviourEvent, BuiltSwarm, Wire, WireConfig, WrappedSwarmEvent, build_swarm};

    const COLUMN: u64 = 5;

    /// A whole fulu column of a block of two (equal) blobs, whose cells and
    /// proofs are real. Its header is signed by nobody.
    fn two_blob_sidecar(slot: Slot, column: u64) -> fulu::DataColumnSidecar {
        let mut sidecar = valid_shaped_sidecar(slot, column);
        sidecar.column = vec![sidecar.column[0].clone(); 2].try_into().unwrap();
        sidecar.kzg_proofs = vec![sidecar.kzg_proofs[0]; 2].try_into().unwrap();
        sidecar.kzg_commitments = vec![sidecar.kzg_commitments[0]; 2].try_into().unwrap();
        sidecar
    }

    fn header_of(sidecar: &fulu::DataColumnSidecar) -> PartialDataColumnHeader {
        PartialDataColumnHeader {
            kzg_commitments: sidecar.kzg_commitments.clone(),
            signed_block_header: sidecar.signed_block_header.clone(),
            kzg_commitments_inclusion_proof: sidecar.kzg_commitments_inclusion_proof.clone(),
        }
    }

    fn block_of(sidecar: &fulu::DataColumnSidecar) -> Block {
        let root = DataColumnSidecar::Fulu(sidecar.clone()).block_root();
        Block::fulu(root, header_of(sidecar))
    }

    /// The cells of `sidecar` at `rows`, and nothing in the others.
    fn holding(sidecar: &fulu::DataColumnSidecar, rows: &[usize]) -> Arc<Cells> {
        let cell = |row: usize| (sidecar.column[row].clone(), sidecar.kzg_proofs[row]);
        let cells = (0..sidecar.column.len()).map(|row| rows.contains(&row).then(|| cell(row)));
        Arc::new(cells.collect())
    }

    fn parts(available: [bool; 2], requests: [bool; 2]) -> Vec<u8> {
        PartialDataColumnPartsMetadata {
            available: bitmap(2, |row| available[row]),
            requests: bitmap(2, |row| requests[row]),
        }
        .to_ssz()
    }

    /// A fulu server custodying [`COLUMN`] and column 6, whose swarm commands
    /// are captured, with a two-blob sidecar of the current slot.
    async fn fulu_server() -> (
        P2PServer,
        UnboundedReceiver<SwarmCommand>,
        fulu::DataColumnSidecar,
    ) {
        let mut server = scheduled_beacon_server().await;
        let (swarm_handle, commands) = SwarmHandle::capturing();
        server.swarm_handle = swarm_handle;
        let Wire::Beacon(wire) = &mut server.wire else {
            unreachable!("a beacon wire");
        };
        wire.custody_columns = vec![COLUMN, 6];
        wire.topics.fork_digest = wire.fork_digest;
        let sidecar = two_blob_sidecar(wire.wall_slot(), COLUMN);
        (server, commands, sidecar)
    }

    fn topic(server: &P2PServer, column: u64) -> TopicHash {
        let digest = server.wire.beacon().expect("a beacon wire").fork_digest;
        IdentTopic::new(topics::data_column_topic_name(digest, column)).hash()
    }

    /// The columns published in parts, with the rows each publish held.
    fn published(commands: &mut UnboundedReceiver<SwarmCommand>) -> Vec<(TopicHash, Vec<bool>)> {
        let mut published = Vec::new();
        while let Ok(command) = commands.try_recv() {
            if let SwarmCommand::PublishPartial { topic, partial } = command {
                let held = partial.cells.iter().map(Option::is_some).collect();
                published.push((topic.hash(), held));
            }
        }
        published
    }

    /// [`triage`] of a message from a new peer.
    fn send(
        server: &mut P2PServer,
        topic: &TopicHash,
        group: GroupId,
        body: Option<Vec<u8>>,
    ) -> Result<Option<Check>, Outcome> {
        let (peer, now) = (PeerId::random(), Instant::now());
        triage(server, peer, topic, group.encode(), body, now)
    }

    /// Run `check` here, as [`spawn`] does on a blocking thread, and act on it.
    fn run(server: &mut P2PServer, check: Check) -> Outcome {
        let (outcome, header_valid) = check.run(&server.store);
        let checked = Checked {
            check,
            outcome,
            header_valid,
        };
        conclude(server, checked);
        outcome
    }

    #[test]
    fn a_group_id_is_a_version_byte_and_the_containers_ssz() {
        let root = Root::repeat_byte(7);
        let fulu = GroupId::Fulu { root };
        assert_eq!(fulu.encode(), [&[0][..], &root.0].concat());
        let gloas = GroupId::Gloas { root, slot: 258 };
        let slot = 258u64.to_le_bytes();
        assert_eq!(gloas.encode(), [&[1][..], &root.0, &slot].concat());

        assert_eq!(GroupId::parse(&fulu.encode(), ForkName::Fulu), Ok(fulu));
        assert_eq!(GroupId::parse(&gloas.encode(), ForkName::Gloas), Ok(gloas));
        // Unknown to the topic's fork: ignored, not held against the peer.
        let ignored = Err(Outcome::Ignore(IgnoreReason::UnsupportedFork));
        assert_eq!(GroupId::parse(&gloas.encode(), ForkName::Fulu), ignored);
        assert_eq!(GroupId::parse(&[2; 33], ForkName::Fulu), ignored);
        let undecodable = Err(Outcome::Reject(RejectReason::Decode));
        assert_eq!(GroupId::parse(&[], ForkName::Fulu), undecodable);
        assert_eq!(GroupId::parse(&[0; 12], ForkName::Fulu), undecodable);
    }

    /// A peer that said nothing yet gets the header, once whatever the column,
    /// and no cells. One that sent a message about the block has it.
    #[test]
    fn the_header_is_pushed_once_to_each_peer_without_it() {
        let sidecar = two_blob_sidecar(1, COLUMN);
        let block = Arc::new(block_of(&sidecar));
        let outgoing = OutgoingPartial::new(block.clone(), holding(&sidecar, &[0, 1]));
        let other_column = OutgoingPartial::new(block, holding(&sidecar, &[]));

        let peer = PeerId::random();
        let action = outgoing.partial_action_from_metadata(peer, None).unwrap();
        let (message, metadata) = action.send.expect("the header is pushed");
        let message = fulu::PartialDataColumnSidecar::from_ssz_bytes(&message).unwrap();
        assert_eq!(message.header.first(), Some(&header_of(&sidecar)));
        assert_eq!(message.cells_present_bitmap.len(), 2);
        assert_eq!(message.cells_present_bitmap.count_ones(), 0);
        assert!(message.partial_column.is_empty());
        assert!(metadata.as_slice().is_empty(), "what it holds is unknown");
        for outgoing in [&outgoing, &other_column] {
            let action = outgoing.partial_action_from_metadata(peer, None).unwrap();
            assert!(action.send.is_none());
        }

        let aware = PeerId::random();
        let theirs = parts([true; 2], [true; 2]);
        let action = other_column.partial_action_from_metadata(aware, Some(&theirs));
        assert!(action.unwrap().need);
        let action = outgoing.partial_action_from_metadata(aware, None).unwrap();
        assert!(action.send.is_none());
    }

    /// A peer is sent the cells it asks for, lacks, and this node holds.
    #[test]
    fn a_peer_is_sent_only_the_cells_it_asks_for_and_lacks() {
        let sidecar = two_blob_sidecar(1, COLUMN);
        let block = Arc::new(block_of(&sidecar));
        let whole = OutgoingPartial::new(block.clone(), holding(&sidecar, &[0, 1]));
        let half = OutgoingPartial::new(block, holding(&sidecar, &[0]));
        let ask = |outgoing: &OutgoingPartial, available, requests| {
            let theirs = parts(available, requests);
            outgoing
                .partial_action_from_metadata(PeerId::random(), Some(&theirs))
                .unwrap()
        };

        let action = ask(&whole, [true, false], [true, true]);
        assert!(!action.need, "it has nothing this node lacks");
        let (message, metadata) = action.send.expect("row 1 is missing there");
        let message = fulu::PartialDataColumnSidecar::from_ssz_bytes(&message).unwrap();
        assert_eq!(message.cells_present_bitmap, bitmap(2, |row| row == 1));
        assert_eq!(message.partial_column[..], sidecar.column[1..]);
        assert_eq!(message.kzg_proofs[..], sidecar.kzg_proofs[1..]);
        assert!(message.header.is_empty());
        assert_eq!(metadata.as_slice(), parts([true, true], [true, true]));

        assert!(ask(&whole, [false; 2], [false; 2]).send.is_none());
        let action = ask(&half, [false, true], [true, true]);
        assert!(action.need && action.send.is_some());
        assert!(ask(&half, [true, false], [true, true]).send.is_none());

        let longer = PartialDataColumnPartsMetadata {
            available: bitmap(3, |_| false),
            requests: bitmap(3, |_| true),
        };
        let refused = whole.partial_action_from_metadata(PeerId::random(), Some(&longer.to_ssz()));
        assert!(refused.is_err(), "the block has two blobs");
    }

    /// Gossipsub takes a publish that adds nothing to the last one for stale.
    #[test]
    fn metadata_only_grows() {
        let mut ours = Parts::default();
        assert!(ours.as_slice().is_empty());
        assert!(ours.update(&parts([true, false], [true; 2])).unwrap());
        assert!(!ours.update(&parts([false; 2], [true; 2])).unwrap());
        assert_eq!(ours.as_slice(), parts([true, false], [true; 2]));
        assert!(ours.update(&parts([false, true], [false; 2])).unwrap());
        assert_eq!(ours.as_slice(), parts([true; 2], [true; 2]));
        assert!(ours.update(&[]).is_err());
    }

    /// A header alone is validated; once it is, its block opens and all of
    /// each custodied column is asked for. A copy meanwhile waits on it.
    #[tokio::test]
    async fn a_valid_header_opens_its_block() {
        let (mut server, mut commands, sidecar) = fulu_server().await;
        let block = block_of(&sidecar);
        let (group, body) = (block.group, block.push.as_ref().unwrap().message.clone());
        let topic_ = topic(&server, COLUMN);

        let check = send(&mut server, &topic_, group, Some(body.clone()))
            .unwrap()
            .expect("the header needs checking");
        assert!(matches!(check.against, Against::Header(_)));
        assert_eq!(
            send(&mut server, &topic_, group, Some(body.clone())).err(),
            Some(Outcome::Ignore(IgnoreReason::AlreadySeen))
        );
        // Its parent is unknown to this store, so nothing opens.
        let outcome = run(&mut server, check);
        assert_eq!(outcome, Outcome::Queue(QueueReason::ParentUnknown));
        assert!(server.partial_columns.headers.is_empty());
        assert!(published(&mut commands).is_empty());

        let check = send(&mut server, &topic_, group, Some(body.clone()))
            .unwrap()
            .expect("it is not remembered as checked");
        let checked = Checked {
            check,
            outcome: Outcome::Accept,
            header_valid: true,
        };
        conclude(&mut server, checked);
        assert_eq!(
            published(&mut commands),
            [
                (topic(&server, COLUMN), vec![false; 2]),
                (topic(&server, 6), vec![false; 2])
            ]
        );
        assert_eq!(
            send(&mut server, &topic_, group, Some(body)).err(),
            Some(Outcome::Ignore(IgnoreReason::AlreadySeen))
        );
    }

    /// Cells are verified once, however many peers send them, kept, passed on,
    /// and make a whole sidecar when the last one is here.
    #[tokio::test]
    async fn cells_add_up_to_a_whole_sidecar() {
        let (mut server, mut commands, sidecar) = fulu_server().await;
        let chain = Arc::new(RecordingChain::default());
        server.blockchain = Some(chain.clone());
        let block = Arc::new(block_of(&sidecar));
        let group = block.group;
        open(&mut server, block_of(&sidecar));
        published(&mut commands);
        let topic_ = topic(&server, COLUMN);
        let message = |rows: &[usize]| Some(block.cells_message(&holding(&sidecar, rows), rows));

        let first = send(&mut server, &topic_, group, message(&[0]))
            .unwrap()
            .expect("a new cell");
        assert_eq!(
            send(&mut server, &topic_, group, message(&[0])).err(),
            Some(Outcome::Ignore(IgnoreReason::AlreadySeen)),
            "it is being verified"
        );
        let both = send(&mut server, &topic_, group, message(&[0, 1]))
            .unwrap()
            .expect("one new cell");
        assert_eq!(both.cells.rows, [1]);

        assert_eq!(run(&mut server, first), Outcome::Accept);
        assert_eq!(
            published(&mut commands),
            [(topic_.clone(), vec![true, false])]
        );
        assert!(chain.sidecar_batches.lock().unwrap().is_empty());
        assert_eq!(
            send(&mut server, &topic_, group, message(&[0])).err(),
            Some(Outcome::Ignore(IgnoreReason::AlreadySeen)),
            "it is held"
        );

        assert_eq!(run(&mut server, both), Outcome::Accept);
        assert_eq!(published(&mut commands), [(topic_, vec![true, true])]);
        assert_eq!(
            *chain.sidecar_batches.lock().unwrap(),
            [vec![DataColumnSidecar::Fulu(sidecar.clone())]]
        );
        let header = &sidecar.signed_block_header.message;
        let seen = &server.seen_columns;
        assert!(seen.contains(header.slot, header.proposer_index, COLUMN));
        let state = server.partial_columns.open.get(&group.root()).unwrap();
        assert!(state.verifying.is_empty());
    }

    /// A bad cell is held against its sender and not kept, and says nothing of
    /// the good one another peer sends for the same row.
    #[tokio::test]
    async fn an_invalid_cell_is_reported_and_not_kept() {
        let (mut server, mut commands, sidecar) = fulu_server().await;
        let block = block_of(&sidecar);
        let group = block.group;
        open(&mut server, block_of(&sidecar));
        published(&mut commands);
        let topic_ = topic(&server, COLUMN);

        let mut forged = sidecar.clone();
        forged.kzg_proofs = vec![valid_shaped_sidecar(1, 9).kzg_proofs[0]; 2]
            .try_into()
            .unwrap();
        forged.column = vec![vec![1u8; forged.column[0].len()].try_into().unwrap(); 2]
            .try_into()
            .unwrap();
        let body = |sidecar| Some(block.cells_message(&holding(sidecar, &[0]), &[0]));
        let bad = send(&mut server, &topic_, group, body(&forged));
        let good = send(&mut server, &topic_, group, body(&sidecar));
        let (bad, good) = (bad.unwrap().unwrap(), good.unwrap().unwrap());
        let sender = bad.peer;

        assert_eq!(run(&mut server, bad), Outcome::Reject(RejectReason::Kzg));
        assert!(matches!(
            commands.try_recv(),
            Ok(SwarmCommand::ReportInvalidPartial { peer, topic }) if peer == sender && topic == topic_
        ));
        assert!(commands.try_recv().is_err(), "nothing is published for it");
        assert_eq!(run(&mut server, good), Outcome::Accept);
        assert_eq!(published(&mut commands), [(topic_, vec![true, false])]);
    }

    /// Messages that never reach a blocking thread, and why.
    #[tokio::test]
    async fn a_message_nothing_can_be_done_with_is_answered_at_once() {
        let (mut server, mut commands, sidecar) = fulu_server().await;
        let block = block_of(&sidecar);
        let group = block.group;
        let topic_ = topic(&server, COLUMN);
        let cells = Some(block.cells_message(&holding(&sidecar, &[0]), &[0]));

        assert_eq!(
            send(&mut server, &topic_, group, cells.clone()).err(),
            Some(Outcome::Ignore(IgnoreReason::HeaderUnseen))
        );
        assert!(send(&mut server, &topic_, group, None).unwrap().is_none());
        assert!(published(&mut commands).is_empty(), "the block is not open");

        open(&mut server, block_of(&sidecar));
        published(&mut commands);
        // The peer says what it has or wants, which only gossipsub reads: this
        // node answers with what it has itself.
        assert!(send(&mut server, &topic_, group, None).unwrap().is_none());
        assert_eq!(published(&mut commands), [(topic_.clone(), vec![false; 2])]);
        let elsewhere = topic(&server, 9);
        assert_eq!(
            send(&mut server, &elsewhere, group, cells.clone()).err(),
            Some(Outcome::Ignore(IgnoreReason::AlreadySeen)),
            "column 9 is not custodied"
        );
        let wire = server.wire.beacon().unwrap();
        let bound = size_bounds::max_partial_data_column_sidecar_size(ForkName::Fulu, &wire.config);
        assert_eq!(
            send(&mut server, &topic_, group, Some(vec![0; bound + 1])).err(),
            Some(Outcome::Reject(RejectReason::Oversized))
        );
        assert_eq!(
            send(&mut server, &topic_, group, Some(vec![0; 40])).err(),
            Some(Outcome::Reject(RejectReason::Decode))
        );

        let places = server.partial_columns.places.clone();
        let _all = places.try_acquire_many(CHECK_PLACES as u32).unwrap();
        assert_eq!(
            send(&mut server, &topic_, group, cells.clone()).err(),
            Some(Outcome::Ignore(IgnoreReason::Overloaded))
        );
        let Wire::Beacon(wire) = &mut server.wire else {
            unreachable!("a beacon wire");
        };
        wire.partial_columns = false;
        assert!(send(&mut server, &topic_, group, cells).unwrap().is_none());
    }

    /// Gossipsub sends a peer that takes partial messages no whole sidecar, so
    /// each one accepted from gossip is published in parts, and opens its
    /// block.
    #[tokio::test]
    async fn an_accepted_whole_column_is_published_in_parts() {
        let (mut server, mut commands, sidecar) = fulu_server().await;
        let object = Validated::Column(Box::new(DataColumnSidecar::Fulu(sidecar)));
        let id = libp2p::gossipsub::MessageId::new(b"column");
        let mut settle = |outcome| {
            crate::beacon::verdict::settle_message(&mut server, &id, outcome, &object);
            published(&mut commands)
        };
        assert!(settle(Outcome::Reject(RejectReason::Kzg)).is_empty());
        let topics: Vec<Vec<bool>> = settle(Outcome::Accept)
            .into_iter()
            .map(|(_, held)| held)
            .collect();
        assert_eq!(topics, [vec![true; 2], vec![false; 2]]);
    }

    /// A config in `fork` from genesis on, one slot after it, and the digest
    /// it runs under.
    fn config_at(fork: ForkName) -> (Config, ForkDigest) {
        let config = ForkName::ALL
            .into_iter()
            .filter(|other| *other <= fork)
            .fold(Config::mainnet(), |config, fork| {
                config.with_fork_epoch(fork, 0)
            });
        let config = Config {
            genesis_time: unix_now_ms() / 1000 - config.seconds_per_slot,
            ..config
        };
        let digest = ForkSchedule::new(&config, Root::ZERO).digest_at(0);
        (config, digest)
    }

    /// A gloas message about a block not imported yet is kept, one per peer
    /// and column.
    #[tokio::test]
    async fn gloas_cells_wait_for_their_block() {
        let (config, digest) = config_at(ForkName::Gloas);
        let mut server = unconnected_beacon_server(config, 0).await;
        let Wire::Beacon(wire) = &mut server.wire else {
            unreachable!("a beacon wire");
        };
        wire.custody_columns = vec![COLUMN];
        wire.fork_digest = digest;
        wire.topics.fork_digest = digest;
        let topic_ = topic(&server, COLUMN);
        let peer = PeerId::random();
        for byte in 1..=3 {
            let block = Block::gloas(Root::repeat_byte(byte), 1, vec![Default::default(); 2]);
            let sidecar = two_blob_sidecar(1, COLUMN);
            let body = block.cells_message(&holding(&sidecar, &[0]), &[0]);
            let group_id = block.group.encode();
            let triaged = triage(
                &mut server,
                peer,
                &topic_,
                group_id,
                Some(body),
                Instant::now(),
            );
            assert_eq!(
                triaged.err(),
                Some(Outcome::Queue(QueueReason::BlockUnknown))
            );
        }
        let parked = &server.partial_columns.parked;
        assert_eq!(parked.len(), 1);
        let (_, kept) = parked.iter().next().unwrap();
        assert_eq!(kept.root, Root::repeat_byte(3));
    }

    /// Two swarms on loopback, each having heard that the other takes partial
    /// messages on [`COLUMN`].
    async fn connected_swarms(config: &Config, digest: ForkDigest) -> [BuiltSwarm; 2] {
        let build = |key: u8| {
            let mut swarm = beacon_test_swarm_config(config);
            swarm.node_key = vec![key; 32];
            let WireConfig::Beacon(wire) = &mut swarm.wire else {
                unreachable!("a beacon wire");
            };
            wire.fork_digest = digest;
            wire.custody_columns = vec![COLUMN];
            build_swarm(swarm).expect("swarm builds")
        };
        let (mut a, mut b) = (build(1), build(2));
        let address = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = b.swarm.select_next_some().await
                && address.iter().any(|part| matches!(part, Protocol::Tcp(_)))
            {
                break address.with_p2p(b.local_peer_id).expect("adds a peer id");
            }
        };
        a.swarm.dial(address).expect("dial is accepted");
        let column = topics::data_column_topic_name(digest, COLUMN);
        let takes_partials = |event| {
            matches!(
                event,
                SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(
                    libp2p::gossipsub::Event::Subscribed {
                        topic,
                        supports_partial: true,
                        requests_partial: true,
                        ..
                    }
                )) if topic.as_str() == column
            )
        };
        let (mut a_heard, mut b_heard) = (false, false);
        while !(a_heard && b_heard) {
            tokio::select! {
                event = a.swarm.select_next_some() => a_heard |= takes_partials(event),
                event = b.swarm.select_next_some() => b_heard |= takes_partials(event),
            }
        }
        [a, b]
    }

    /// `giver`, which holds `sidecar`, and a node that opened its block meet
    /// on a real connection. Nothing whole is published, and yet the other
    /// node ends up handing its chain the whole sidecar.
    async fn exchange(fork: ForkName) {
        const SLOT: Slot = 1;
        let (config, digest) = config_at(fork);
        let [a, b] = connected_swarms(&config, digest).await;
        let mut giver = unconnected_beacon_server(config.clone(), 0).await;
        let mut taker = unconnected_beacon_server(config, 0).await;
        let root = Root::repeat_byte(8);
        let sidecar = match fork {
            ForkName::Gloas => {
                let stored =
                    stored_gloas_block_and_sidecars(&mut taker.store, SLOT, root, &[COLUMN]);
                DataColumnSidecar::Gloas(stored[0].clone())
            }
            _ => DataColumnSidecar::Fulu(two_blob_sidecar(SLOT, COLUMN)),
        };

        let (events, handle) = start_swarm_adapter(a.swarm, HashMap::new());
        crate::test_support::drain_swarm_events(events);
        (giver.swarm_handle, giver.wire) = (handle, a.wire);
        let (events, handle) = start_swarm_adapter(b.swarm, HashMap::new());
        (taker.swarm_handle, taker.wire) = (handle, b.wire);
        let chain = Arc::new(RecordingChain::default());
        taker.blockchain = Some(chain.clone());

        on_full_columns(&mut giver, std::slice::from_ref(&sidecar));
        if let DataColumnSidecar::Fulu(sidecar) = &sidecar {
            open(&mut taker, block_of(sidecar));
        }
        let actor = taker.start();
        spawn_listener(actor.context(), events.map(WrappedSwarmEvent));
        if fork == ForkName::Gloas {
            use ethlambda_network_api::BlockChainToP2P as _;
            actor.block_state_ready(root).expect("the actor runs");
        }

        let received = async {
            loop {
                if let Some(batch) = chain.sidecar_batches.lock().unwrap().first() {
                    return batch.clone();
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let received = tokio::time::timeout(Duration::from_secs(20), received)
            .await
            .expect("the cells arrive");
        assert_eq!(received, [sidecar]);
    }

    #[tokio::test]
    async fn two_nodes_exchange_the_cells_of_a_fulu_column() {
        exchange(ForkName::Fulu).await;
    }

    #[tokio::test]
    async fn two_nodes_exchange_the_cells_of_a_gloas_column() {
        exchange(ForkName::Gloas).await;
    }
}
