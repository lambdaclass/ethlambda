//! The `execution_optimistic` flag the Beacon API and its event stream carry.
//!
//! Before gloas a block's payload ran inside the block, so the flag is whether
//! that block sits in the store's optimistic set
//! ([`Store::is_beacon_optimistic`]). From gloas on the payload travels in a
//! separate envelope that may arrive late or never, and a gloas block never
//! enters that set: its import asks the execution layer nothing. Its
//! payload's verdict is recorded apart, in
//! [`Store::beacon_block_payload_status`]. So two different questions share
//! the flag:
//!
//! - an envelope is optimistic iff that payload's verdict is not `VALID`
//!   ([`Store::is_beacon_payload_optimistic`]);
//! - a block, state, header or head is optimistic iff the latest FULL payload
//!   the block builds on is not `VALID`
//!   ([`Store::is_beacon_block_optimistic`]). The block's own payload does not
//!   count: the block itself was imported without it, and a withheld payload
//!   must not make the chain look unverified.
//!
//! Here rather than in the API crate because both the Beacon API and the
//! chain actor's event stream answer the question, and the chain actor's
//! crate cannot depend on the API's.
//!
//! Finality prunes both records, and a block's flag is still asked for after
//! it. A block the finalized one descends from answers with the finalized
//! block's flag: nothing below finality can be validated apart from it, and
//! its own verdict is gone by design. A stored block below it on a fork that
//! lost is not such a block, so it is still read on its own: the finalized
//! chain's verdict says nothing about that fork's payloads, and with its
//! verdict pruned a gloas one reads as optimistic. The finalized block itself reads the payload
//! it builds on, which is below it, so that one verdict is kept through the
//! prune ([`Store::beacon_finalized_payload_base`],
//! [`Store::prune_beacon_block_payload_statuses`]).
//!
//! Everything here only reads the store, and an answer that cannot be worked
//! out is optimistic: this flag gates signing, so an unknown gets the cautious
//! reading. The payload links are therefore looked up or derived here instead
//! of through fork choice, whose `ensure_payload_link` records what it derives
//! and panics on a failed read.

use ethlambda_types::{
    beacon::{
        containers::SignedBeaconBlock,
        fork_choice::{BlockPayloadLink, PayloadStatus, PayloadStatusEnum},
    },
    primitives::H256,
};

use crate::Store;

/// Where a block's `execution_optimistic` flag is read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerdictSource {
    /// The optimistic set's entry for the pre-gloas block named here: the
    /// block itself, or the pre-gloas ancestor whose payload a gloas block
    /// builds on.
    OptimisticSet(H256),
    /// The recorded verdict on the payload of the gloas block named here: the
    /// latest FULL payload the block builds on, which belongs to an ancestor.
    PayloadVerdict(H256),
    /// The chain ran out below the block (an anchor whose parent is not
    /// stored), so nothing is left to doubt.
    Settled,
    /// A block or a link could not be read, so the cautious reading applies.
    Unknown,
}

impl Store {
    /// Whether the payload of the block at `root` is not yet vouched for by
    /// the execution layer: the flag an envelope response or event carries.
    ///
    /// An unrecorded gloas verdict reads as `NOT_VALIDATED`, so an envelope
    /// the store holds but has no verdict for is optimistic.
    pub fn is_beacon_payload_optimistic(&self, root: H256) -> bool {
        self.payload_is_not_valid(root)
    }

    /// Whether the block at `root` rests on a payload that is not `VALID`: the
    /// flag a block, state, header or head response or event carries.
    ///
    /// A block the finalized one descends from answers with the finalized
    /// block's flag (see the module documentation). Any other, a block of a
    /// fork that lost below finality included, is read from
    /// [`Self::verdict_source`]: a pre-gloas block from the optimistic set,
    /// a gloas block from the verdict of the FULL payload it builds on, where
    /// none recorded is `NOT_VALIDATED`. A
    /// chain that runs out (an anchor whose parent is below the retained
    /// window) has nothing left to doubt, so it is not optimistic. A block or
    /// link that cannot be read is optimistic.
    pub fn is_beacon_block_optimistic(&self, root: H256) -> bool {
        let finalized = self.beacon_finalized_checkpoint().root;
        let source = if root == finalized || self.is_finalized_ancestor(root, finalized) {
            self.finalized_verdict_source(finalized)
        } else {
            self.verdict_source(root)
        };
        match source {
            VerdictSource::OptimisticSet(block) => self.is_beacon_optimistic(block),
            VerdictSource::PayloadVerdict(block) => {
                self.beacon_block_payload_status(block) != PayloadStatusEnum::Valid
            }
            VerdictSource::Settled => false,
            VerdictSource::Unknown => true,
        }
    }

    /// The gloas block whose payload verdict the finalized block's flag is
    /// read from: the latest FULL payload the finalized block builds on.
    ///
    /// `None` when there is no such verdict to keep: the finalized block is
    /// pre-gloas, the payload it builds on is a pre-gloas block's (which the
    /// optimistic set answers for), it is an anchor with nothing stored below
    /// it, or it cannot be read.
    ///
    /// That block is below the finalized one, where finality prunes verdicts
    /// and neither a resume nor a `VALID` answer's walk reaches. So the prune
    /// keeps it, and the chain actor seeds and validates it by name.
    pub fn beacon_finalized_payload_base(&self) -> Option<H256> {
        let finalized = self.beacon_finalized_checkpoint().root;
        self.gloas_payload_base(finalized)
    }

    /// [`Self::beacon_finalized_payload_base`] for a finalized root the
    /// caller already holds.
    pub(crate) fn gloas_payload_base(&self, finalized: H256) -> Option<H256> {
        match self.finalized_verdict_source(finalized) {
            VerdictSource::PayloadVerdict(base) => Some(base),
            VerdictSource::OptimisticSet(_) | VerdictSource::Settled | VerdictSource::Unknown => {
                None
            }
        }
    }

    /// [`Self::verdict_source`] for the finalized block, remembered per
    /// finalized root.
    ///
    /// Finality's sweep runs on every tick and every import and needs this to
    /// know which verdict to keep, and every answer for a block at or below
    /// finality reads it. The walk decodes at least one block, so it is done
    /// once per finalized block rather than each time, and what is remembered
    /// names the entry to read with no further lookup. The answer follows
    /// from the stored blocks alone, so it does not change while the
    /// finalized root does not. An `Unknown` is not remembered: it is a
    /// failed read, which a later one may not repeat.
    fn finalized_verdict_source(&self, finalized: H256) -> VerdictSource {
        if let Some((root, source)) = self.beacon.lock().unwrap().finalized_verdict_source
            && root == finalized
        {
            return source;
        }
        let source = self.verdict_source(finalized);
        if source != VerdictSource::Unknown {
            self.beacon.lock().unwrap().finalized_verdict_source = Some((finalized, source));
        }
        source
    }

    /// Where `root`'s flag is read from.
    ///
    /// A pre-gloas block is its own payload. A gloas block walks back through
    /// the blocks whose payload branch the child skipped (`Empty`) until it
    /// reaches the FULL payload the chain actually builds on, which is a
    /// gloas block's or, at the fork boundary, a pre-gloas one's.
    fn verdict_source(&self, root: H256) -> VerdictSource {
        let mut current = root;
        loop {
            let Some(link) = self.payload_link_or_derived(current) else {
                return VerdictSource::Unknown;
            };
            if !link.is_gloas() {
                return VerdictSource::OptimisticSet(current);
            }
            let parent = match self.get_signed_block(&current) {
                Ok(Some(block)) => block.parent_root(),
                Ok(None) | Err(_) => return VerdictSource::Unknown,
            };
            match link.parent_status() {
                Some(PayloadStatus::Full) => {
                    return match self.payload_link_or_derived(parent) {
                        Some(BlockPayloadLink::PreGloas) => VerdictSource::OptimisticSet(parent),
                        Some(BlockPayloadLink::Gloas { .. }) => {
                            VerdictSource::PayloadVerdict(parent)
                        }
                        None => VerdictSource::Unknown,
                    };
                }
                Some(PayloadStatus::Empty) => current = parent,
                // A pending parent status never comes out of a block's own bid.
                Some(PayloadStatus::Pending) | None => return VerdictSource::Settled,
            }
        }
    }

    /// Whether `root` is a block the finalized one descends from: a stored
    /// block at a lower slot, on the branch of the canonical index that the
    /// finalized block is on too.
    ///
    /// The slot alone is not enough. A block of a fork that lost stays stored
    /// after finality passes its slot, and can be asked for by root. The
    /// finalized chain's verdict says nothing about its payloads.
    ///
    /// The index holds one root per slot on the branch ending at the stored
    /// head. That is the finalized block's branch only once the head has
    /// followed finality there: an import moves the finalized checkpoint
    /// first and recomputes the head after, and in between the index still
    /// names the old head's branch, which the finalized block may not be on.
    /// So the index has to name the finalized block as well, and that is
    /// asked first: an index that held the finalized block when it was read
    /// holds nothing but its ancestors below it from then on, since no later
    /// head leaves a finalized block's branch.
    ///
    /// `false` when a slot cannot be read or the index names either block
    /// differently or not at all (a slot below its first row included), which
    /// leaves `root` to be judged on its own.
    fn is_finalized_ancestor(&self, root: H256, finalized: H256) -> bool {
        let (Some(slot), Some(finalized_slot)) = (
            self.try_beacon_block_slot(&root),
            self.try_beacon_block_slot(&finalized),
        ) else {
            return false;
        };
        if slot >= finalized_slot {
            return false;
        }
        let [at_finalized, at_block] = self.try_canonical_roots_at_slots([finalized_slot, slot]);
        at_finalized == Some(finalized) && at_block == Some(root)
    }

    /// `root`'s payload link: the one fork choice recorded, or one derived
    /// from the stored blocks without recording it. `None` when it cannot be
    /// worked out.
    ///
    /// The derivation is `derive_payload_link`'s: a gloas block's parent
    /// status is FULL when its bid names the parent's block hash (or the
    /// parent is pre-gloas), and unknown when the parent is not stored, which
    /// is the anchor.
    fn payload_link_or_derived(&self, root: H256) -> Option<BlockPayloadLink> {
        if let Some(link) = self.payload_link(&root) {
            return Some(link);
        }
        match self.get_signed_block(&root).ok()?? {
            SignedBeaconBlock::Phase0(_)
            | SignedBeaconBlock::Altair(_)
            | SignedBeaconBlock::Bellatrix(_)
            | SignedBeaconBlock::Capella(_)
            | SignedBeaconBlock::Deneb(_)
            | SignedBeaconBlock::Electra(_)
            | SignedBeaconBlock::Fulu(_) => Some(BlockPayloadLink::PreGloas),
            SignedBeaconBlock::Gloas(block) => {
                let parent_status = match self.get_signed_block(&block.message.parent_root).ok()? {
                    None => None,
                    Some(SignedBeaconBlock::Gloas(parent)) => {
                        let wanted = block
                            .message
                            .body
                            .signed_execution_payload_bid
                            .message
                            .parent_block_hash;
                        let held = parent
                            .message
                            .body
                            .signed_execution_payload_bid
                            .message
                            .block_hash;
                        Some(if wanted == held {
                            PayloadStatus::Full
                        } else {
                            PayloadStatus::Empty
                        })
                    }
                    Some(_) => Some(PayloadStatus::Full),
                };
                Some(BlockPayloadLink::Gloas { parent_status })
            }
            // A lean block is never in a beacon store.
            SignedBeaconBlock::Lean(_) => None,
        }
    }

    /// Whether the payload of the block at `root` is not (known to be)
    /// `VALID`.
    ///
    /// A pre-gloas block's payload is its own, so it reads the optimistic
    /// set; a gloas root reads its recorded verdict, where none recorded is
    /// `NOT_VALIDATED`. Unknown links are not valid.
    fn payload_is_not_valid(&self, root: H256) -> bool {
        match self.payload_link_or_derived(root) {
            Some(BlockPayloadLink::PreGloas) => self.is_beacon_optimistic(root),
            Some(BlockPayloadLink::Gloas { .. }) => {
                self.beacon_block_payload_status(root) != PayloadStatusEnum::Valid
            }
            None => true,
        }
    }
}
