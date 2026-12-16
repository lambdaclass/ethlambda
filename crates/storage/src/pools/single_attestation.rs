//! PQ's validated single attestations, held until a block packs them.
//!
//! PQ has no aggregates (EIP-8558): a proposer builds its block's
//! attestations from the `SingleAttestation`s of the one attestation subnet,
//! so every vote gossip (or the Beacon API) accepted is kept here, whole,
//! with its own leanXMSS signature. [`super::AttestationPool`] is the
//! counterpart of the forks whose signatures aggregate.
//!
//! The pool also tells a vote submitted twice from a new one. A validator
//! client sends a vote again when it does not know whether the first request
//! got through, and the second one needs neither another leanXMSS
//! verification nor, once a peer has the vote, another publish. So each vote
//! submitted to this node is held with how far its publication has got
//! ([`Publication`]): whoever publishes it claims it first
//! ([`SingleAttestationPool::claim_publish`]) and says afterwards whether a
//! peer was handed it ([`SingleAttestationPool::publish_settled`]). One no peer
//! took is owed again, and the next submission publishes it. It is announced
//! as accepted once ([`SingleAttestationPool::announce`]): by gossip when a
//! peer sent it, else by the first submission whose publish was handed over,
//! whichever request that is.

use std::collections::BTreeMap;
use std::sync::Arc;

use ethlambda_types::beacon::{
    containers::pq,
    primitives::{Epoch, ValidatorIndex, XmssPubkey},
};

/// A vote this node has verified, and the key it verified it under: a block
/// producer whose state holds that same key for the attester need not verify
/// the signature again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedVote {
    pub attestation: pq::SingleAttestation,
    pub pubkey: XmssPubkey,
}

/// How far a held vote has got towards this node's peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Publication {
    /// A peer sent it or was handed it.
    Done,
    /// Submitted to this node for the subnet `subnet_id`, and no peer has it.
    Owed { subnet_id: u64 },
    /// The same, with its publish under way.
    UnderWay { subnet_id: u64 },
}

#[derive(Debug)]
struct HeldVote {
    vote: Arc<VerifiedVote>,
    publication: Publication,
    /// Whether this node has said it accepted the vote: gossip does for every
    /// vote a peer sent, a submission once its publish is handed over.
    announced: bool,
}

/// One vote per attester and target epoch, the first one accepted: the key
/// gossip's own seen cache uses. That bounds the pool by the attesting sets of
/// the epochs it keeps, the newest one and the one before it, which are the
/// only ones a block may still include.
#[derive(Debug, Default)]
pub struct SingleAttestationPool {
    votes: BTreeMap<(Epoch, ValidatorIndex), HeldVote>,
}

impl SingleAttestationPool {
    /// Keeps the first vote per target epoch and attester, and drops the
    /// votes of every epoch older than the one before it. `false` when one is
    /// already held, or when the vote is itself that old. Callers insert only
    /// validated votes.
    ///
    /// For a vote a peer sent: the same vote held as still owed a publish is
    /// owed none now.
    pub fn insert(&mut self, vote: VerifiedVote) -> bool {
        self.hold(vote, Publication::Done)
    }

    /// [`Self::insert`] for a vote submitted to this node, owed a publish on
    /// `subnet_id`: see [`Self::claim_publish`].
    pub fn insert_submitted(&mut self, vote: VerifiedVote, subnet_id: u64) -> bool {
        self.hold(vote, Publication::Owed { subnet_id })
    }

    fn hold(&mut self, vote: VerifiedVote, publication: Publication) -> bool {
        let epoch = vote.attestation.data.target.epoch;
        let key = (epoch, vote.attestation.attester_index);
        // A peer's vote is announced by the gossip that accepted it.
        let announced = publication == Publication::Done;
        if let Some(held) = self.votes.get_mut(&key) {
            if announced && held.vote.attestation == vote.attestation {
                held.publication = Publication::Done;
                held.announced = true;
            }
            return false;
        }
        let vote = Arc::new(vote);
        let held = HeldVote {
            vote,
            publication,
            announced,
        };
        self.votes.insert(key, held);
        let newest = self
            .votes
            .last_key_value()
            .map_or(epoch, |(&(newest, _), _)| newest);
        self.votes = self.votes.split_off(&(newest.saturating_sub(1), 0));
        self.votes.contains_key(&key)
    }

    /// The vote held for `attester` and `target_epoch`.
    pub fn get(&self, target_epoch: Epoch, attester: ValidatorIndex) -> Option<Arc<VerifiedVote>> {
        let held = self.votes.get(&(target_epoch, attester))?;
        Some(held.vote.clone())
    }

    /// Take on publishing the vote held for `attester` and `target_epoch`:
    /// the vote and the subnet it goes to, or `None` when a peer has it or
    /// another caller is publishing it. Whoever gets it must report back with
    /// [`Self::publish_settled`].
    pub fn claim_publish(
        &mut self,
        target_epoch: Epoch,
        attester: ValidatorIndex,
    ) -> Option<(Arc<VerifiedVote>, u64)> {
        let held = self.votes.get_mut(&(target_epoch, attester))?;
        let Publication::Owed { subnet_id } = held.publication else {
            return None;
        };
        held.publication = Publication::UnderWay { subnet_id };
        Some((held.vote.clone(), subnet_id))
    }

    /// The publish [`Self::claim_publish`] handed out has ended. `delivered`
    /// says whether a peer was handed the vote; without it the vote is owed
    /// again.
    pub fn publish_settled(
        &mut self,
        target_epoch: Epoch,
        attester: ValidatorIndex,
        delivered: bool,
    ) {
        let Some(held) = self.votes.get_mut(&(target_epoch, attester)) else {
            return;
        };
        if let Publication::UnderWay { subnet_id } = held.publication {
            held.publication = if delivered {
                Publication::Done
            } else {
                Publication::Owed { subnet_id }
            };
        }
    }

    /// Take on announcing the vote held for `attester` and `target_epoch` as
    /// accepted: `true` the first time it is asked, for whoever then says so,
    /// `false` after, and for a vote a peer sent, which gossip announced.
    pub fn announce(&mut self, target_epoch: Epoch, attester: ValidatorIndex) -> bool {
        let Some(held) = self.votes.get_mut(&(target_epoch, attester)) else {
            return false;
        };
        !std::mem::replace(&mut held.announced, true)
    }

    /// Every vote held, by target epoch, then attester.
    pub fn votes(&self) -> Vec<Arc<VerifiedVote>> {
        self.votes.values().map(|held| held.vote.clone()).collect()
    }

    pub fn len(&self) -> usize {
        self.votes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.votes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethlambda_types::beacon::containers::{AttestationData, Checkpoint};
    use ethlambda_types::beacon::primitives::XmssSignature;

    fn vote(epoch: Epoch, attester_index: ValidatorIndex, slot: u64) -> VerifiedVote {
        VerifiedVote {
            attestation: pq::SingleAttestation {
                committee_index: 0,
                attester_index,
                data: AttestationData {
                    slot,
                    target: Checkpoint {
                        epoch,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                signature: XmssSignature::default(),
            },
            pubkey: XmssPubkey::default(),
        }
    }

    #[test]
    fn the_first_vote_per_attester_and_epoch_is_kept() {
        let mut pool = SingleAttestationPool::default();
        assert!(pool.insert(vote(5, 1, 160)));
        assert!(!pool.insert(vote(5, 1, 161)));
        assert!(pool.insert(vote(5, 2, 161)));
        assert!(pool.insert(vote(6, 1, 192)));
        let held: Vec<(Epoch, ValidatorIndex, u64)> = pool
            .votes()
            .iter()
            .map(|vote| {
                let attestation = &vote.attestation;
                let data = &attestation.data;
                (data.target.epoch, attestation.attester_index, data.slot)
            })
            .collect();
        assert_eq!(held, [(5, 1, 160), (5, 2, 161), (6, 1, 192)]);
    }

    #[test]
    fn votes_no_block_can_include_any_more_are_dropped() {
        let mut pool = SingleAttestationPool::default();
        assert!(pool.insert(vote(5, 1, 160)));
        assert!(pool.insert(vote(6, 1, 192)));
        assert!(pool.insert(vote(7, 1, 224)));
        assert_eq!(pool.len(), 2, "epoch 5 left with epoch 7's first vote");
        assert!(!pool.insert(vote(5, 2, 160)), "too old to keep");
        assert_eq!(pool.len(), 2);
    }

    /// A submitted vote is published by one caller at a time, again after a
    /// publish that reached nobody, and never once a peer has it.
    #[test]
    fn a_submitted_vote_is_published_until_a_peer_has_it() {
        let mut pool = SingleAttestationPool::default();
        assert!(pool.insert_submitted(vote(5, 1, 160), 3));
        assert!(!pool.insert_submitted(vote(5, 1, 160), 3));
        let (claimed, subnet_id) = pool.claim_publish(5, 1).expect("owed");
        assert_eq!((claimed.attestation.data.slot, subnet_id), (160, 3));
        assert!(pool.claim_publish(5, 1).is_none(), "under way");

        pool.publish_settled(5, 1, false);
        assert!(pool.claim_publish(5, 1).is_some(), "owed again");
        pool.publish_settled(5, 1, true);
        assert!(pool.claim_publish(5, 1).is_none());
        // A late answer of the failed publish changes nothing.
        pool.publish_settled(5, 1, false);
        assert!(pool.claim_publish(5, 1).is_none());
        assert!(pool.claim_publish(5, 2).is_none(), "no such vote");
    }

    /// A vote is announced once: by gossip when a peer sent it, else by the
    /// first submission to hand it over, however many requests carried it.
    #[test]
    fn a_vote_is_announced_once() {
        let mut pool = SingleAttestationPool::default();
        assert!(pool.insert_submitted(vote(5, 1, 160), 3));
        assert!(pool.announce(5, 1));
        assert!(!pool.announce(5, 1));
        assert!(pool.insert(vote(5, 2, 160)));
        assert!(!pool.announce(5, 2), "gossip announced it");
        // Submitted first, then heard from a peer before any hand-over.
        assert!(pool.insert_submitted(vote(5, 3, 160), 0));
        assert!(!pool.insert(vote(5, 3, 160)));
        assert!(!pool.announce(5, 3));
        // Another vote of the same validator says nothing of the one held.
        assert!(pool.insert_submitted(vote(5, 4, 160), 0));
        assert!(!pool.insert(vote(5, 4, 161)));
        assert!(pool.announce(5, 4));
        assert!(!pool.announce(5, 5), "no such vote");
    }

    #[test]
    fn a_vote_a_peer_sent_is_owed_no_publish() {
        let mut pool = SingleAttestationPool::default();
        assert!(pool.insert(vote(5, 1, 160)));
        assert!(pool.claim_publish(5, 1).is_none());
        // Submitted here first, then heard from a peer.
        assert!(pool.insert_submitted(vote(5, 2, 160), 0));
        assert!(!pool.insert(vote(5, 2, 160)));
        assert!(pool.claim_publish(5, 2).is_none());
        // Another vote of the same validator says nothing of the one held.
        assert!(pool.insert_submitted(vote(5, 3, 160), 0));
        assert!(!pool.insert(vote(5, 3, 161)));
        assert!(pool.claim_publish(5, 3).is_some());
    }
}
