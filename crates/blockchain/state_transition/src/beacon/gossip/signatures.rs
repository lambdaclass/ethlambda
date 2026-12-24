//! A gossip rule's signature checks, run where the rule stands or collected
//! so a whole batch of messages is verified together.
//!
//! Gossip judges one message at a time and checks each signature where its
//! rule stands ([`VerifyNow`]). The Beacon API's submission endpoints judge a
//! validator client's whole batch at once: there the same rules run with
//! their signature checks collected ([`Collect`]) into an [`Unverified`]
//! answer, and [`settle`] verifies every check of the batch in one
//! random-weighted pairing batch (`bls::verify_signature_sets`). Only when
//! that batch fails does it verify the checks one at a time, so each message
//! still gets exactly the verdict a check of its own would have given.
//!
//! A rule whose signatures guard costly work after them (an attestation's
//! committee derivation; an aggregate's committee and its attesters' keys,
//! behind the aggregator's two signatures) is split into stages at that work,
//! and the batch settles each stage before any message goes on to the next:
//! one pairing batch per stage, so a message that does not authenticate
//! never reaches the work its signatures guard, as gossip's order of rules
//! has it.
//!
//! Nothing here skips a check (see `bls`'s module documentation): an
//! [`Unverified`] answer can be read only through [`settle`] or
//! [`settle_checked`], which hand it back only once every one of its checks
//! has verified.
//!
//! A collected rule that fails a later check cannot tell whether one of its
//! earlier, still unverified signatures would have failed first, so its
//! verdict is not exact: the caller runs the rule again with [`VerifyNow`]
//! for that message, which costs its signatures only for a message that
//! fails anyway. A check whose key or signature does not even decode fails
//! the collected rule the same way.

use super::Outcome;
use crate::beacon::bls::{
    CheckedSignature, EthFastAggregate, SignatureSet, verify_signature_sets,
    verify_signature_sets_checked,
};

/// How a rule runs its signature checks.
pub trait Signatures {
    /// One check: `set` resolved (`None` when its key or signature does not
    /// decode, which no pairing can save), and the verdict its failure gives.
    fn check(&mut self, set: Option<SignatureSet>, failure: Outcome) -> Result<(), Outcome>;

    /// `eth_fast_aggregate_verify`'s check: decided without a pairing, or by
    /// the pairing it carries.
    fn check_eth_fast_aggregate(
        &mut self,
        check: EthFastAggregate,
        failure: Outcome,
    ) -> Result<(), Outcome> {
        match check {
            EthFastAggregate::Valid => Ok(()),
            EthFastAggregate::Invalid => self.check(None, failure),
            EthFastAggregate::Pairing(set) => self.check(Some(set), failure),
        }
    }
}

/// Every check run where the rule stands, its failure ending the rule: what
/// gossip does, and what a batch falls back to for a message whose collected
/// rule failed.
pub struct VerifyNow;

impl Signatures for VerifyNow {
    fn check(&mut self, set: Option<SignatureSet>, failure: Outcome) -> Result<(), Outcome> {
        if set.is_some_and(|set| set.verify()) {
            Ok(())
        } else {
            Err(failure)
        }
    }
}

/// Every check collected, in the order the rule runs them, for [`settle`].
#[derive(Default)]
pub struct Collect(Vec<(SignatureSet, Outcome)>);

impl Signatures for Collect {
    fn check(&mut self, set: Option<SignatureSet>, failure: Outcome) -> Result<(), Outcome> {
        match set {
            Some(set) => {
                self.0.push((set, failure));
                Ok(())
            }
            // Fails without a pairing. Not taken as the exact verdict: see
            // the module documentation.
            None => Err(failure),
        }
    }
}

impl Collect {
    /// `value`, the rule's answer, held until [`settle`] has verified the
    /// checks collected for it.
    pub fn hold<T>(self, value: T) -> Unverified<T> {
        Unverified {
            value,
            checks: self.0,
        }
    }
}

/// A rule's answer whose signature checks have not run yet. Readable only
/// through [`settle`] or [`settle_checked`].
#[must_use = "an unverified answer is usable only once `settle` has verified it"]
pub struct Unverified<T> {
    value: T,
    checks: Vec<(SignatureSet, Outcome)>,
}

impl<T> Unverified<T> {
    /// How many signature checks are waiting on this answer.
    pub fn pending_checks(&self) -> usize {
        self.checks.len()
    }
}

/// Every item's checks verified, in one batch: `Ok` with an item's answer
/// when every one of its checks verifies, otherwise the verdict of the first
/// of its checks that does not, in the order its rule ran them.
///
/// One random-weighted batch over every check of every item first; it fails
/// as a whole when any one check does, and only then is each item's checks
/// verified one at a time, so a batch with a bad signature still names
/// exactly which message and which check. An item with no checks passes.
pub fn settle<T>(items: Vec<Unverified<T>>) -> Vec<Result<T, Outcome>> {
    let sets: Vec<SignatureSet> = items
        .iter()
        .flat_map(|item| item.checks.iter().map(|(set, _)| set.clone()))
        .collect();
    if verify_signature_sets(&sets) {
        return items.into_iter().map(|item| Ok(item.value)).collect();
    }
    items
        .into_iter()
        .map(
            |item| match item.checks.iter().find(|(set, _)| !set.verify()) {
                Some((_, failure)) => Err(*failure),
                None => Ok(item.value),
            },
        )
        .collect()
}

/// [`settle`], also handing back each item's verified signatures, in the order
/// its rule collected the checks: for a caller that keeps a signature once it
/// verifies (an attestation's, which the attestation pool sums without
/// checking it again).
///
/// The same verdicts as [`settle`]: one batch over every check first, and only
/// when it fails each item's checks verified one at a time, up to its first
/// failure. Each signature is checked by exactly one pairing, the batch's or
/// its own, and comes out of that pairing (`verify_signature_sets_checked`,
/// `SignatureSet::verify_checked`), so none is handed back unverified.
pub(super) fn settle_checked<T>(
    items: Vec<Unverified<T>>,
) -> Vec<Result<(T, Vec<CheckedSignature>), Outcome>> {
    let sets: Vec<SignatureSet> = items
        .iter()
        .flat_map(|item| item.checks.iter().map(|(set, _)| set.clone()))
        .collect();
    if let Some(checked) = verify_signature_sets_checked(&sets) {
        let mut checked = checked.into_iter();
        return items
            .into_iter()
            .map(|item| {
                let signatures = checked.by_ref().take(item.checks.len()).collect();
                Ok((item.value, signatures))
            })
            .collect();
    }
    items
        .into_iter()
        .map(|item| {
            let signatures = item
                .checks
                .iter()
                .map(|(set, failure)| set.verify_checked().ok_or(*failure))
                .collect::<Result<Vec<_>, Outcome>>()?;
            Ok((item.value, signatures))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::bls::DST;
    use crate::beacon::gossip::RejectReason;
    use crate::beacon::primitives::{BlsPubkey, BlsSignature, Root};
    use blst::min_pk::SecretKey;

    fn key(seed: u8) -> SecretKey {
        let mut ikm = [seed; 32];
        ikm[0] = ikm[0].wrapping_add(1);
        SecretKey::key_gen(&ikm, &[]).unwrap()
    }

    fn pubkey(seed: u8) -> BlsPubkey {
        BlsPubkey(key(seed).sk_to_pk().to_bytes())
    }

    fn sign(seed: u8, message: Root) -> BlsSignature {
        BlsSignature(key(seed).sign(message.as_slice(), DST, &[]).to_bytes())
    }

    /// Validator `seed`'s check over `message`, signed by `signer`: valid
    /// exactly when the two agree.
    fn set(seed: u8, signer: u8, message: u8) -> SignatureSet {
        let message = Root::repeat_byte(message);
        SignatureSet::single(&pubkey(seed), message, &sign(signer, message)).unwrap()
    }

    const SELECTION: Outcome = Outcome::Reject(RejectReason::SelectionProof);
    const AGGREGATOR: Outcome = Outcome::Reject(RejectReason::AggregatorSignature);
    const AGGREGATE: Outcome = Outcome::Reject(RejectReason::AggregateSignature);

    /// `checks` collected and held for `value`.
    fn held(value: u32, checks: Vec<(SignatureSet, Outcome)>) -> Unverified<u32> {
        let mut collect = Collect::default();
        for (set, failure) in checks {
            collect.check(Some(set), failure).unwrap();
        }
        collect.hold(value)
    }

    /// A valid batch hands every answer back; one with bad checks names, per
    /// item, the first of its checks that fails, in its rule's order, and
    /// still hands back every item whose checks all verify.
    #[test]
    fn settle_names_each_items_first_failing_check() {
        let valid = || {
            vec![
                held(
                    0,
                    vec![(set(1, 1, 1), SELECTION), (set(1, 1, 2), AGGREGATOR)],
                ),
                held(1, vec![(set(2, 2, 1), SELECTION)]),
                held(2, Vec::new()),
            ]
        };
        assert_eq!(settle(valid()), vec![Ok(0), Ok(1), Ok(2)]);

        let mixed = vec![
            held(
                0,
                vec![(set(1, 1, 1), SELECTION), (set(1, 9, 2), AGGREGATOR)],
            ),
            held(1, vec![(set(2, 2, 1), SELECTION)]),
            held(
                2,
                vec![
                    (set(3, 9, 1), SELECTION),
                    (set(3, 3, 2), AGGREGATOR),
                    (set(3, 9, 3), AGGREGATE),
                ],
            ),
            held(
                3,
                vec![(set(4, 4, 1), SELECTION), (set(4, 9, 3), AGGREGATE)],
            ),
            held(4, Vec::new()),
        ];
        assert_eq!(
            settle(mixed),
            vec![
                Err(AGGREGATOR),
                Ok(1),
                Err(SELECTION),
                Err(AGGREGATE),
                Ok(4)
            ]
        );
        assert!(settle::<u32>(Vec::new()).is_empty());
    }

    /// [`settle_checked`] gives [`settle`]'s verdicts, through the batch and
    /// through its one-at-a-time fallback alike, and hands each item that
    /// passes its own verified signatures, in its rule's order.
    #[test]
    fn settle_checked_hands_back_each_passing_items_signatures() {
        let signed = |signer: u8, message: u8| sign(signer, Root::repeat_byte(message));
        let bytes = |settled: Vec<Result<(u32, Vec<CheckedSignature>), Outcome>>| {
            settled
                .into_iter()
                .map(|item| {
                    item.map(|(value, signatures)| {
                        let bytes: Vec<_> = signatures.iter().map(|s| *s.bytes()).collect();
                        (value, bytes)
                    })
                })
                .collect::<Vec<_>>()
        };

        let valid = vec![
            held(
                0,
                vec![(set(1, 1, 1), SELECTION), (set(1, 1, 2), AGGREGATOR)],
            ),
            held(1, vec![(set(2, 2, 1), SELECTION)]),
            held(2, Vec::new()),
        ];
        assert_eq!(
            bytes(settle_checked(valid)),
            vec![
                Ok((0, vec![signed(1, 1), signed(1, 2)])),
                Ok((1, vec![signed(2, 1)])),
                Ok((2, Vec::new())),
            ]
        );

        let mixed = vec![
            held(
                0,
                vec![(set(1, 1, 1), SELECTION), (set(1, 9, 2), AGGREGATOR)],
            ),
            held(1, vec![(set(2, 2, 1), SELECTION)]),
            held(
                2,
                vec![(set(3, 9, 1), SELECTION), (set(3, 3, 2), AGGREGATOR)],
            ),
        ];
        assert_eq!(
            bytes(settle_checked(mixed)),
            vec![Err(AGGREGATOR), Ok((1, vec![signed(2, 1)])), Err(SELECTION)]
        );
        assert!(settle_checked::<u32>(Vec::new()).is_empty());
    }

    /// A batch that settles verifies the same checks [`VerifyNow`] does, one
    /// by one: the same verdict for every check, valid or not.
    #[test]
    fn a_batch_agrees_with_checks_run_where_the_rule_stands() {
        for (seed, signer) in [(1, 1), (1, 2), (3, 3)] {
            let one = set(seed, signer, 7);
            let now = VerifyNow.check(Some(one.clone()), SELECTION);
            let batched = settle(vec![held(5, vec![(one, SELECTION)])]).remove(0);
            assert_eq!(
                now.map(|()| 5),
                batched,
                "validator {seed} signed by {signer}"
            );
        }
    }

    /// A check whose inputs do not decode fails at once either way: there is
    /// no pairing to collect, and the collected rule stops there, so its
    /// caller runs it again where each check stands.
    #[test]
    fn an_undecodable_check_fails_at_once() {
        assert_eq!(VerifyNow.check(None, AGGREGATE), Err(AGGREGATE));
        let mut collect = Collect::default();
        assert_eq!(collect.check(None, AGGREGATE), Err(AGGREGATE));
        assert_eq!(collect.hold(()).pending_checks(), 0);
        assert_eq!(
            VerifyNow.check_eth_fast_aggregate(EthFastAggregate::Invalid, AGGREGATE),
            Err(AGGREGATE)
        );
        let mut collect = Collect::default();
        assert_eq!(
            collect.check_eth_fast_aggregate(EthFastAggregate::Valid, AGGREGATE),
            Ok(())
        );
        assert_eq!(collect.hold(()).pending_checks(), 0, "nothing to verify");
    }
}
