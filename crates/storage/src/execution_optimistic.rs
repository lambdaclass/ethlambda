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
//! Finality prunes both scratch records, and a block's flag is still asked
//! for after it. A block the finalized one descends from answers with the
//! finalized block's flag, whatever its own persisted record says: a
//! payload's ancestors are valid with it, so a finalized block that is not
//! optimistic vouches for every block below it, and while it is optimistic
//! every block below it reads so too, the cautious reading. A block from
//! before bellatrix (phase0, altair) is the exception: it carries no
//! execution payload, so it is never optimistic. Whether a block is one the
//! finalized block descends from is read from the blocks' summaries and the
//! canonical index, and when that read fails the block is optimistic too,
//! rather than read on its own. A stored block
//! below it on a fork that lost is not such a block, so it is still read on
//! its own: the finalized chain's verdict says nothing about that fork's
//! payloads (see "Below finality" for what answers then). The finalized
//! block itself reads the payload it builds on, which is below it. A gloas
//! one's scratch verdict is kept through the prune
//! ([`Store::beacon_finalized_payload_base`],
//! [`Store::prune_beacon_block_payload_statuses`]); a pre-gloas one, at the
//! fork boundary, leaves the optimistic set with the rest and is answered by
//! its persisted record. The walks a `VALID` answer starts stop at the
//! finalized block, so the chain actor validates either by name
//! ([`Store::beacon_finalized_execution_base`]).
//!
//! Everything here only reads the store, and an answer that cannot be worked
//! out is optimistic: this flag gates signing, so an unknown gets the cautious
//! reading. The payload links are therefore looked up or derived here instead
//! of through fork choice, whose `ensure_payload_link` records what it derives
//! and panics on a failed read.
//!
//! # Below finality
//!
//! The scratch verdicts (the optimistic set, the gloas status map) are pruned
//! below the finalized slot, which used to turn an old block's answer into
//! whatever an absent entry reads as. Every scratch verdict is also persisted
//! (`beacon_api_index::ExecutionVerdict`; a restart's seed over a record that
//! cannot be read is the one exception, leaving that record as it is), and
//! that record survives the prune and a restart, is never moved from `VALID`
//! or `INVALID` back to `NotValidated`,
//! and is carried down to the payloads a validated one builds on
//! ([`Store::promote_durable_ancestors`]). It answers once the scratch has
//! nothing to say:
//!
//! - a pre-gloas payload in the optimistic set, or whose record is `INVALID`
//!   or cannot be read, is optimistic. Otherwise, above the finalized slot
//!   the set stays authoritative, exactly as before: a missing persisted row
//!   there (an upgraded directory, a test fixture) must not flip a live
//!   block, whose flag stops validator duties. At or below it the record
//!   decides, and with no record a block on the finalized chain is not
//!   optimistic while one on a branch that lost is
//!   ([`Store::pre_gloas_payload_not_valid`]);
//! - a gloas payload reads its scratch verdict while the map holds one, at
//!   any slot, then its record, and with neither it is optimistic
//!   ([`Store::gloas_payload_not_valid`]).

use ethlambda_types::{
    beacon::{
        containers::SignedBeaconBlock,
        fork::ForkName,
        fork_choice::{BlockPayloadLink, PayloadStatus, PayloadStatusEnum},
    },
    primitives::H256,
};

use crate::{
    Store,
    beacon_api_index::{CursorUpdate, ExecutionVerdict},
    error::Error,
    store::Chain,
};

/// The most ancestors [`Store::promote_durable_ancestors`] promotes in one
/// walk, and the most blocks one EL-parent search below finality reads: a
/// bound on the work one `VALID` verdict can buy, far past any stretch an
/// execution client stays `SYNCING` across in practice. A longer stretch is
/// finished by the next verdicts, which resume from the cursor this one
/// records.
pub const MAX_DURABLE_PROMOTION_HOPS: usize = 8192;

/// What one walk of [`Store::promote_durable_ancestors`] found.
struct AncestorWalk {
    /// The ancestors to record `Valid`, nearest first.
    promoted: Vec<H256>,
    /// Where the walk resumes, when it stopped at the bound with more left
    /// to promote, or at a read that failed with more possibly left.
    resume_from: Option<H256>,
}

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
    /// [`Self::verdict_source`]: a pre-gloas payload from the optimistic set
    /// and its persisted record ([`Self::pre_gloas_payload_not_valid`]), a
    /// gloas one from its scratch verdict and then its persisted record,
    /// where having neither reads as `NOT_VALIDATED`
    /// ([`Self::gloas_payload_not_valid`]).
    /// A chain that runs out (an anchor whose parent is below the retained
    /// window) has nothing left to doubt, so it is not optimistic, and nor is
    /// a block from before bellatrix (phase0, altair) below the finalized
    /// one, which carries no execution payload: the finalized block's flag
    /// does not reach it. A
    /// block, link or finalized checkpoint that cannot be read is optimistic,
    /// and so is a block whose place against the finalized one cannot be
    /// read (see [`Self::is_finalized_ancestor`]).
    pub fn is_beacon_block_optimistic(&self, root: H256) -> bool {
        let Some(checkpoint) = self.try_latest_finalized() else {
            return true;
        };
        let finalized = checkpoint.root;
        let ancestor = if root == finalized {
            false
        } else {
            // Unknown whether the finalized block's flag applies, and the
            // block's own records must not answer instead: a block validated
            // on its own would then read as validated below an optimistic
            // finalized block.
            let Ok(ancestor) = self.is_finalized_ancestor(root, finalized) else {
                return true;
            };
            ancestor
        };
        let source = if root == finalized || ancestor {
            self.finalized_verdict_source(finalized)
        } else {
            self.verdict_source(root)
        };
        let optimistic = match source {
            VerdictSource::OptimisticSet(block) => self.pre_gloas_payload_not_valid(block),
            VerdictSource::PayloadVerdict(block) => self.gloas_payload_not_valid(block),
            VerdictSource::Settled => false,
            VerdictSource::Unknown => true,
        };
        // Asked only of an ancestor's optimistic answer, the one it changes.
        // Every other block, the finalized one included, reads its own
        // payload's verdict when it is pre-gloas (a gloas block is never
        // before bellatrix), where [`Self::below_finality_verdict`] applies
        // the same rule.
        optimistic && !(ancestor && self.is_before_bellatrix(root))
    }

    /// Whether the block at `root` is from before bellatrix (phase0, altair),
    /// so carries no execution payload to doubt. Read from the block's own
    /// fork, as [`Self::below_finality_verdict`] does. `false` when its
    /// summary cannot be read or it is not stored, which leaves an optimistic
    /// answer as it is.
    fn is_before_bellatrix(&self, root: H256) -> bool {
        matches!(
            self.api_block_summary(&root),
            Ok(Some(summary)) if summary.fork < ForkName::Bellatrix
        )
    }

    /// The gloas block whose payload verdict the finalized block's flag is
    /// read from: the latest FULL payload the finalized block builds on.
    ///
    /// `None` when there is no such verdict to keep: the store is lean, the
    /// finalized block is pre-gloas, the payload it builds on is a pre-gloas
    /// block's (which the optimistic set and its persisted record answer
    /// for), it is an anchor with nothing stored below it, or it (or the
    /// finalized checkpoint) cannot be read.
    ///
    /// That block is below the finalized one, where finality prunes scratch
    /// verdicts and neither a resume's reseeding nor a `VALID` answer's walk
    /// reaches. So the prune keeps its scratch verdict, and the chain actor
    /// seeds it on resume and validates it by name
    /// ([`Self::beacon_finalized_execution_base`]).
    pub fn beacon_finalized_payload_base(&self) -> Option<H256> {
        if self.chain != Chain::Beacon {
            return None;
        }
        let finalized = self.try_latest_finalized()?.root;
        self.gloas_payload_base(finalized)
    }

    /// The block whose payload the finalized block builds on, when that block
    /// is below the finalized one: [`Self::beacon_finalized_payload_base`]'s
    /// gloas block or, at the fork boundary, the last pre-gloas block, whose
    /// flag the optimistic set answers for until finality's sweep drops it,
    /// and its persisted record after.
    ///
    /// Every walk a `VALID` answer starts stops at the finalized block, one
    /// payload above this one, so the chain actor validates it by name.
    /// `None` when the store is lean, the finalized block is pre-gloas (its
    /// payload is its own, which those walks reach), it is an anchor with
    /// nothing stored below it, or it (or the finalized checkpoint) cannot be
    /// read.
    pub fn beacon_finalized_execution_base(&self) -> Option<H256> {
        if self.chain != Chain::Beacon {
            return None;
        }
        let finalized = self.try_latest_finalized()?.root;
        match self.finalized_verdict_source(finalized) {
            VerdictSource::PayloadVerdict(base) => Some(base),
            VerdictSource::OptimisticSet(base) => (base != finalized).then_some(base),
            VerdictSource::Settled | VerdictSource::Unknown => None,
        }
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
    ///
    /// A lean store has no payload to read a flag from, and its blocks decode
    /// through readers that panic on a failed read, so it answers `Unknown`
    /// without reading anything: the walk would reach the same answer.
    fn finalized_verdict_source(&self, finalized: H256) -> VerdictSource {
        if self.chain != Chain::Beacon {
            return VerdictSource::Unknown;
        }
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
    /// The slots come from the blocks' summaries ([`Self::api_block_summary`],
    /// which decodes the block only when none is indexed), as every Beacon
    /// API path reads a block's slot, so a response answered from the index
    /// alone never needs the block's own row.
    ///
    /// `Ok(false)` when either block is not stored or the index names either
    /// one differently or not at all (a slot below its first row included),
    /// which leaves `root` to be judged on its own. An error when a summary,
    /// a block row read in its place, or an index row cannot be read or does
    /// not decode: whether `root` is such a block is then unknown, which is
    /// not the same as knowing it is not.
    fn is_finalized_ancestor(&self, root: H256, finalized: H256) -> Result<bool, Error> {
        let (Some(block), Some(finalized_block)) = (
            self.api_block_summary(&root)?,
            self.api_block_summary(&finalized)?,
        ) else {
            return Ok(false);
        };
        let (slot, finalized_slot) = (block.slot, finalized_block.slot);
        if slot >= finalized_slot {
            return Ok(false);
        }
        // The finalized block's row first, for the reason given above.
        let at_finalized = self.canonical_root_at_slot(finalized_slot)?;
        let at_block = self.canonical_root_at_slot(slot)?;
        Ok(at_finalized == Some(finalized) && at_block == Some(root))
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
                    Some(
                        SignedBeaconBlock::Phase0(_)
                        | SignedBeaconBlock::Altair(_)
                        | SignedBeaconBlock::Bellatrix(_)
                        | SignedBeaconBlock::Capella(_)
                        | SignedBeaconBlock::Deneb(_)
                        | SignedBeaconBlock::Electra(_)
                        | SignedBeaconBlock::Fulu(_),
                    ) => Some(PayloadStatus::Full),
                    // A lean block is never in a beacon store.
                    Some(SignedBeaconBlock::Lean(_)) => None,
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
            Some(BlockPayloadLink::PreGloas) => self.pre_gloas_payload_not_valid(root),
            Some(BlockPayloadLink::Gloas { .. }) => self.gloas_payload_not_valid(root),
            None => true,
        }
    }

    /// A pre-gloas block's own payload: in the optimistic set, explicitly
    /// invalidated, or, once the set no longer covers it, what was persisted
    /// (see the module's "Below finality").
    ///
    /// An `INVALID` verdict on record is read before the slot rule: an
    /// invalidated block leaves the optimistic set (it is refused, not
    /// awaiting an answer), so above finality the set alone would read it as
    /// validated. Whatever its slot, it never reports `false`. A record that
    /// cannot be read is optimistic.
    fn pre_gloas_payload_not_valid(&self, root: H256) -> bool {
        if self.is_beacon_optimistic(root) {
            return true;
        }
        match self.api_execution_verdict(&root) {
            Ok(Some(ExecutionVerdict::Invalid)) | Err(_) => return true,
            Ok(Some(ExecutionVerdict::Valid | ExecutionVerdict::NotValidated) | None) => {}
        }
        self.below_finality_verdict(root).unwrap_or(false)
    }

    /// A gloas block's payload: its scratch verdict while it has one, then the
    /// persisted one, else `NOT_VALIDATED`, since a stored envelope is not
    /// proof the execution client ever judged it.
    fn gloas_payload_not_valid(&self, root: H256) -> bool {
        if self.has_beacon_block_payload_status(root) {
            return self.beacon_block_payload_status(root) != PayloadStatusEnum::Valid;
        }
        match self.api_execution_verdict(&root) {
            Ok(Some(verdict)) => verdict != ExecutionVerdict::Valid,
            Ok(None) | Err(_) => true,
        }
    }

    /// Carry a `VALID` verdict on `root`'s payload to every payload it builds
    /// on whose persisted record still says `NotValidated`, walking the
    /// stored blocks rather than the scratch.
    ///
    /// `optimistic-sync.md`: when a payload becomes `VALID`, every ancestor
    /// payload does too. The chain actor's own walks (`mark_validated`,
    /// `mark_payloads_validated`) follow the scratch set and `LiveChain`,
    /// which finality prunes, so an ancestor imported on `SYNCING` and pruned
    /// before the answer came would keep a `NotValidated` record, and the
    /// Beacon API would report it optimistic for good, across restarts too.
    ///
    /// The walk follows execution ancestry, as the chain actor's does: a
    /// pre-gloas block's payload builds on its parent block's, a gloas
    /// payload on the ancestor whose payload hash its bid names as
    /// `parent_block_hash` (a payload the chain skipped is not promoted). It
    /// stops at the first ancestor whose record is anything but
    /// `NotValidated` (`Valid`, `Invalid`, none) and at a block it cannot
    /// read (below the anchor), so it relies on a `Valid` record meaning its
    /// own ancestors were promoted too.
    ///
    /// One walk promotes at most [`MAX_DURABLE_PROMOTION_HOPS`] ancestors. A
    /// walk that stops there with more to promote records where it stopped
    /// as the cursor (`beacon_api/v1/execution_promotion_cursor`), written in
    /// the same batch as the `Valid` rows it covers: the `Valid` prefix is
    /// never persisted without the means to finish the `NotValidated` suffix
    /// behind it, which every later walk would otherwise stop short of. Each
    /// call first resumes the recorded promotion, then walks from `root`, and
    /// [`Self::durable_verdicts_may_lag`] answers yes while a cursor is
    /// recorded. There is one cursor: a walk from `root` that stops at the
    /// bound while another promotion is still unfinished records its `Valid`
    /// rows without one, and its remaining ancestors stay `NotValidated`,
    /// which reads as optimistic. That takes two separate stretches of more
    /// than [`MAX_DURABLE_PROMOTION_HOPS`] unvalidated payloads at once.
    ///
    /// Reads the store only and writes only the Beacon API's verdict rows,
    /// which consensus never reads. Called by the chain actor alone, so the
    /// cursor's read and rewrite never race. A failed read ends a walk with
    /// what it collected and records where it stopped as the cursor, as the
    /// bound does, so a later walk retries the read and finishes the
    /// promotion; a row that never reads keeps the cursor, and so the
    /// [`Self::durable_verdicts_may_lag`] gate, until it is rewritten. A
    /// cursor row that does not read is never rewritten or deleted: the
    /// promotion it records is unknown, and replacing it could strand that
    /// promotion's `NotValidated` ancestors for good. The walk from `root`
    /// still promotes what it reaches, written without touching the row,
    /// which counts as an unfinished promotion (so the gate stays open), and
    /// a later call resumes from it once it reads again. A failed write is
    /// logged: the records are the API's, and a missing promotion reads as
    /// optimistic, the cautious answer.
    pub fn promote_durable_ancestors(&self, root: H256) {
        self.promote_durable_ancestors_within(root, MAX_DURABLE_PROMOTION_HOPS);
    }

    /// [`Self::promote_durable_ancestors`] with `max_hops` per walk, so tests
    /// can cross the bound with a short chain.
    pub(crate) fn promote_durable_ancestors_within(&self, root: H256, max_hops: usize) {
        if self.chain != Chain::Beacon {
            return;
        }
        // A cursor row that does not read is kept as it is: whatever
        // promotion it records is still unfinished, as far as this call can
        // tell.
        let cursor_row = self.api_promotion_cursor();
        let pending = match &cursor_row {
            Ok(pending) => *pending,
            Err(err) => {
                tracing::warn!(%err, "Reading the execution promotion cursor failed; keeping it");
                None
            }
        };
        let mut cursor = None;
        let mut promoted = Vec::new();
        if let Some(resume) = pending {
            let walk = self.unvalidated_ancestors(resume, max_hops);
            promoted.extend(walk.promoted);
            cursor = walk.resume_from;
        }
        if pending != Some(root) {
            let walk = self.unvalidated_ancestors(root, max_hops);
            promoted.extend(walk.promoted);
            let another_unfinished = cursor.is_some() || cursor_row.is_err();
            match (another_unfinished, walk.resume_from) {
                (false, resume_from) => cursor = resume_from,
                (true, Some(resume_from)) => tracing::warn!(
                    %resume_from,
                    "Another execution verdict promotion is unfinished; this one's older payloads stay optimistic"
                ),
                (true, None) => {}
            }
        }

        let update = match cursor_row {
            Err(_) if promoted.is_empty() => return,
            Err(_) => CursorUpdate::Keep,
            Ok(pending) if promoted.is_empty() && cursor == pending => return,
            Ok(_) => match cursor {
                Some(resume_from) => CursorUpdate::Set(resume_from),
                None => CursorUpdate::Clear,
            },
        };
        if let Err(err) = self.write_promotions(&promoted, update) {
            tracing::warn!(%err, %root, "Persisting promoted execution verdicts failed");
        }
    }

    /// The `NotValidated` payloads `from`'s payload builds on, nearest first,
    /// up to `max_hops` of them, and, when more are left past the bound,
    /// where to resume: the last one collected (or `from`, with none
    /// collected), whose ancestors come next. A failed read ends the walk
    /// with what it collected and resumes the same way, since what it could
    /// not read may still be `NotValidated`.
    fn unvalidated_ancestors(&self, from: H256, max_hops: usize) -> AncestorWalk {
        let mut promoted = Vec::new();
        let mut cursor = from;
        loop {
            let next = self.durable_el_parent(cursor).and_then(|parent| {
                parent
                    .map(|parent| Ok((parent, self.api_execution_verdict(&parent)?)))
                    .transpose()
            });
            let resume_from = match next {
                Ok(Some((parent, Some(ExecutionVerdict::NotValidated)))) => {
                    if promoted.len() < max_hops {
                        promoted.push(parent);
                        cursor = parent;
                        continue;
                    }
                    Some(cursor)
                }
                Ok(Some((_, Some(ExecutionVerdict::Valid | ExecutionVerdict::Invalid) | None)))
                | Ok(None) => None,
                Err(err) => {
                    tracing::warn!(%err, %cursor, "Reading an ancestor to promote its execution verdict failed; resuming from it later");
                    Some(cursor)
                }
            };
            return AncestorWalk {
                promoted,
                resume_from,
            };
        }
    }

    /// Whether a `VALID` verdict may have to be carried below finality: a
    /// promotion is unfinished (its cursor is recorded), or the finalized
    /// block's persisted record is not `Valid`. The cheap gate for a caller
    /// whose scratch holds nothing left to validate. With no promotion
    /// unfinished and the finalized block's payload `Valid`, its own
    /// ancestors were promoted when it was; a payload the chain skipped at
    /// the finalized block is judged by the same record of its parent, which
    /// the finalized block's bid names. A read that fails says yes, so the
    /// walk decides.
    pub fn durable_verdicts_may_lag(&self) -> bool {
        if !matches!(self.api_promotion_cursor(), Ok(None)) {
            return true;
        }
        let Ok(finalized) = self.latest_finalized() else {
            return true;
        };
        !matches!(
            self.api_execution_verdict(&finalized.root),
            Ok(Some(ExecutionVerdict::Valid))
        )
    }

    /// The block whose payload `root`'s payload builds on, read from stored
    /// blocks alone so it works below finality: the parent block for a
    /// pre-gloas block (from its index summary, no block decode), and for a
    /// gloas block the nearest ancestor whose payload hash its bid names.
    /// `None` when there is none to find: a zero parent hash, a block this
    /// store does not hold, or a pre-gloas ancestor that is not the one named
    /// (a pre-gloas payload is its own block's, so nothing older can be).
    fn durable_el_parent(&self, root: H256) -> Result<Option<H256>, Error> {
        let Some(summary) = self.api_block_summary(&root)? else {
            return Ok(None);
        };
        if summary.fork < ForkName::Gloas {
            return Ok(Some(summary.parent_root));
        }
        let Some(SignedBeaconBlock::Gloas(block)) = self.get_signed_block(&root)? else {
            return Ok(None);
        };
        let wanted = block
            .message
            .body
            .signed_execution_payload_bid
            .message
            .parent_block_hash;
        if wanted.is_zero() {
            return Ok(None);
        }
        let mut cursor = block.message.parent_root;
        for _ in 0..MAX_DURABLE_PROMOTION_HOPS {
            let Some(ancestor) = self.get_signed_block(&cursor)? else {
                return Ok(None);
            };
            // Past a pre-gloas block there is no bid to go further back by.
            let (hash, is_gloas) = match &ancestor {
                SignedBeaconBlock::Gloas(gloas) => {
                    let bid = &gloas.message.body.signed_execution_payload_bid.message;
                    (Some(bid.block_hash), true)
                }
                SignedBeaconBlock::Phase0(_)
                | SignedBeaconBlock::Altair(_)
                | SignedBeaconBlock::Bellatrix(_)
                | SignedBeaconBlock::Capella(_)
                | SignedBeaconBlock::Deneb(_)
                | SignedBeaconBlock::Electra(_)
                | SignedBeaconBlock::Fulu(_) => {
                    (ancestor.execution_block_hash_if_execution_block(), false)
                }
                // A lean block is never in a beacon store.
                SignedBeaconBlock::Lean(_) => return Ok(None),
            };
            if hash == Some(wanted) {
                return Ok(Some(cursor));
            }
            if !is_gloas {
                return Ok(None);
            }
            cursor = ancestor.parent_root();
        }
        Ok(None)
    }

    /// The answer for a block the scratch no longer covers: `None` above the
    /// finalized slot, where the scratch is authoritative; otherwise the
    /// persisted verdict, or with none, whether the block is off the
    /// finalized chain. A read that fails is optimistic.
    fn below_finality_verdict(&self, root: H256) -> Option<bool> {
        let Some(finalized) = self.try_latest_finalized() else {
            return Some(true);
        };
        let Ok(Some(summary)) = self.api_block_summary(&root) else {
            return Some(true);
        };
        if summary.slot > finalized.slot {
            return None;
        }
        // A block before bellatrix carries no execution payload to doubt.
        if summary.fork < ForkName::Bellatrix {
            return Some(false);
        }
        match self.api_execution_verdict(&root) {
            Ok(Some(verdict)) => Some(verdict != ExecutionVerdict::Valid),
            // Off the finalized chain, by `Store::is_beacon_block_finalized`'s
            // rule: the index alone can still name the old head's branch
            // right after finality moved. An unreadable answer is optimistic.
            Ok(None) => Some(!matches!(
                self.is_beacon_block_finalized(&root, summary.slot),
                Ok(true)
            )),
            Err(_) => Some(true),
        }
    }
}
