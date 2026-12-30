//! Choosing between this node's own build and the builders' bids for
//! `produceBlockV4`. Pure: no store, no clock.
//!
//! Units differ on the two sides: a bid's value is in Gwei and the execution
//! client's `blockValue` in Wei, and the specification weights the local value
//! by 100 against a bid weighted by `builder_boost_factor`. Everything that
//! compares the two goes through [`choose_payload`], so the conversion lives in
//! one place.

use axum::http::HeaderValue;
use ethlambda_types::beacon::containers::gloas::SignedExecutionPayloadBid;
use ethlambda_types::beacon::primitives::Uint256;

/// Dividing a wei amount by this yields the amount in Gwei times 100, the
/// local value's weight: `wei / 1e9 * 100 == wei / 1e7`.
const WEI_PER_WEIGHTED_GWEI: u128 = 10_000_000;

/// The local build, as the choice sees it.
pub(crate) struct LocalCandidate {
    pub(crate) value_wei: u128,
    /// The execution client's `shouldOverrideBuilder`.
    pub(crate) should_override_builder: bool,
}

/// What a bid is held to and weighted with: its `BuilderEntry`'s for a bid
/// that entry requested, `BuilderConfig`'s own for one seen over p2p.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BidTerms {
    /// How much of the bid's `execution_payment` counts, in Gwei.
    pub(crate) max_execution_payment: u64,
    pub(crate) min_bid: u64,
    pub(crate) builder_boost_factor: u64,
}

/// A bid this node could build on, and the terms that govern it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BidCandidate {
    pub(crate) signed: SignedExecutionPayloadBid,
    pub(crate) terms: BidTerms,
    /// Where the bid was requested, which `Eth-Builder-Url` returns when it
    /// wins. `None` for a p2p bid.
    pub(crate) builder_url: Option<HeaderValue>,
}

impl BidCandidate {
    /// What the bid counts as paying: its `value` plus its `execution_payment`
    /// up to the cap. The sum saturates, as the specification says.
    pub(crate) fn total_gwei(&self) -> u64 {
        let bid = &self.signed.message;
        bid.value
            .saturating_add(bid.execution_payment.min(self.terms.max_execution_payment))
    }

    /// A product of two `u64`s, so it cannot overflow.
    fn weighted(&self) -> u128 {
        u128::from(self.terms.builder_boost_factor) * u128::from(self.total_gwei())
    }
}

// The enum is short-lived (one per block production), so boxing the bid buys
// nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PayloadChoice {
    Local,
    Bid(BidCandidate),
}

/// Saturating conversion of a wei amount: the 32 little-endian bytes of a
/// `uint256` clamped to `u128::MAX`.
pub(crate) fn wei_u128(value: &Uint256) -> u128 {
    let (low, high) = value.0.split_at(16);
    if high.iter().any(|byte| *byte != 0) {
        return u128::MAX;
    }
    u128::from_le_bytes(low.try_into().expect("sixteen bytes"))
}

/// The bid to build on, or the local build.
///
/// 1. A bid whose total is below its own `min_bid` is out. The best of the rest
///    has the highest weighted value (`builder_boost_factor * total`), then the
///    highest total, which is what ranks bids when their factors are `0`, then
///    comes first in `bids`.
/// 2. With no local build, that bid, or `None` if there is none.
/// 3. A local build that asks to override builders wins.
/// 4. Otherwise the bid wins iff its weighted value exceeds the local value in
///    the same weighting: `factor * gwei * 1e9 > 100 * wei`, which for
///    integers is `factor * gwei > floor(wei / 1e7)`.
/// 5. The local build wins a tie, so a factor of `0` prefers it and `u64::MAX`
///    prefers the bid, each unless step 2 or 3 says otherwise.
pub(crate) fn choose_payload(
    local: Option<&LocalCandidate>,
    bids: Vec<BidCandidate>,
) -> Option<PayloadChoice> {
    let best = bids
        .into_iter()
        .filter(|bid| bid.total_gwei() >= bid.terms.min_bid)
        // `max_by_key` keeps the last of equals; reversed, that is the first.
        .rev()
        .max_by_key(|bid| (bid.weighted(), bid.total_gwei()));
    let Some(local) = local else {
        return best.map(PayloadChoice::Bid);
    };
    let weighted_local = local.value_wei / WEI_PER_WEIGHTED_GWEI;
    match best {
        Some(bid) if !local.should_override_builder && bid.weighted() > weighted_local => {
            Some(PayloadChoice::Bid(bid))
        }
        _ => Some(PayloadChoice::Local),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bid(builder: u64, value: u64) -> SignedExecutionPayloadBid {
        let mut signed = SignedExecutionPayloadBid::default();
        signed.message.builder_index = builder;
        signed.message.value = value;
        signed
    }

    /// `choose_payload` with every bid under the same terms, as p2p bids are.
    fn choose(
        local: Option<&LocalCandidate>,
        bids: &[SignedExecutionPayloadBid],
        min_bid: u64,
        builder_boost_factor: u64,
    ) -> Option<PayloadChoice> {
        let terms = BidTerms {
            max_execution_payment: u64::MAX,
            min_bid,
            builder_boost_factor,
        };
        choose_payload(local, bids.iter().map(|bid| under(bid, terms)).collect())
    }

    fn under(signed: &SignedExecutionPayloadBid, terms: BidTerms) -> BidCandidate {
        BidCandidate {
            signed: signed.clone(),
            terms,
            builder_url: None,
        }
    }

    fn chosen_builder(choice: Option<PayloadChoice>) -> u64 {
        match choice {
            Some(PayloadChoice::Bid(bid)) => bid.signed.message.builder_index,
            other => panic!("expected a bid, got {other:?}"),
        }
    }

    fn local(value_wei: u128) -> LocalCandidate {
        LocalCandidate {
            value_wei,
            should_override_builder: false,
        }
    }

    fn picks_bid(choice: Option<PayloadChoice>) -> bool {
        matches!(choice, Some(PayloadChoice::Bid(_)))
    }

    #[test]
    fn a_tie_goes_to_the_local_build() {
        // 1e9 wei is 1 gwei; factor 100 weights both sides to 100.
        let bids = [bid(1, 1)];
        assert_eq!(
            choose(Some(&local(1_000_000_000)), &bids, 0, 100),
            Some(PayloadChoice::Local)
        );
    }

    #[test]
    fn the_floor_at_ten_million_wei_decides_the_boundary() {
        let bids = [bid(1, 1)];
        // One wei short of the tie: the local weighted value floors to 99.
        assert!(picks_bid(choose(Some(&local(999_999_999)), &bids, 0, 100)));
        // Exactly the tie, and above it.
        for wei in [1_000_000_000, 1_000_000_001, 1_000_000_000_000] {
            assert_eq!(
                choose(Some(&local(wei)), &bids, 0, 100),
                Some(PayloadChoice::Local),
                "{wei}"
            );
        }
    }

    #[test]
    fn a_factor_of_zero_prefers_local_and_the_maximum_prefers_the_bid() {
        let bids = [bid(1, 5)];
        assert_eq!(
            choose(Some(&local(1)), &bids, 0, 0),
            Some(PayloadChoice::Local)
        );
        assert!(picks_bid(choose(
            Some(&local(1_000_000_000_000_000)),
            &bids,
            0,
            u64::MAX
        )));
    }

    #[test]
    fn a_factor_of_zero_still_takes_the_bid_when_the_local_build_failed() {
        let bids = [bid(1, 5)];
        assert!(picks_bid(choose(None, &bids, 0, 0)));
    }

    #[test]
    fn the_min_bid_floor_skips_bids_below_it() {
        let bids = [bid(1, 9), bid(2, 5), bid(3, 1)];
        // The best bid is below the floor, and so are the rest.
        assert_eq!(
            choose(Some(&local(0)), &bids, 10, u64::MAX),
            Some(PayloadChoice::Local)
        );
        assert_eq!(choose(None, &bids, 10, u64::MAX), None);
        // The floor is inclusive.
        assert_eq!(chosen_builder(choose(None, &bids, 9, 0)), 1);
    }

    #[test]
    fn the_override_flag_keeps_the_local_build() {
        let bids = [bid(1, u64::MAX)];
        let overriding = LocalCandidate {
            value_wei: 0,
            should_override_builder: true,
        };
        assert_eq!(
            choose(Some(&overriding), &bids, 0, u64::MAX),
            Some(PayloadChoice::Local)
        );
    }

    #[test]
    fn no_local_build_and_no_bid_is_nothing() {
        assert_eq!(choose(None, &[], 0, 100), None);
        assert_eq!(
            choose(Some(&local(1)), &[], 0, 100),
            Some(PayloadChoice::Local)
        );
    }

    /// builder-specs: a payment above the cap adds nothing to the bid.
    #[test]
    fn the_total_counts_execution_payment_up_to_the_cap_and_saturates() {
        let total = |value, execution_payment, max_execution_payment| {
            let mut signed = bid(1, value);
            signed.message.execution_payment = execution_payment;
            let terms = BidTerms {
                max_execution_payment,
                min_bid: 0,
                builder_boost_factor: 100,
            };
            under(&signed, terms).total_gwei()
        };
        assert_eq!(total(3, 5, u64::MAX), 8);
        assert_eq!(total(3, 5, 5), 8);
        assert_eq!(total(3, 5, 4), 7);
        assert_eq!(total(3, 5, 0), 3);
        assert_eq!(total(u64::MAX, 5, u64::MAX), u64::MAX);
    }

    /// Each bid is held to its own floor and weighted by its own factor, so a
    /// lower bid can beat a higher one.
    #[test]
    fn each_bid_competes_under_its_own_terms() {
        let terms = |min_bid, builder_boost_factor| BidTerms {
            max_execution_payment: 0,
            min_bid,
            builder_boost_factor,
        };
        let choose = |bids: &[(u64, u64, BidTerms)]| {
            let bids = bids
                .iter()
                .map(|(builder, value, terms)| under(&bid(*builder, *value), *terms))
                .collect();
            choose_payload(Some(&local(0)), bids)
        };
        assert_eq!(
            chosen_builder(choose(&[(1, 10, terms(0, 100)), (2, 6, terms(0, 200))])),
            2
        );
        // Builder 2's own floor keeps it out; builder 1 has none.
        assert_eq!(
            chosen_builder(choose(&[(1, 10, terms(0, 100)), (2, 60, terms(61, 200))])),
            1
        );
        // The first of equals.
        assert_eq!(
            chosen_builder(choose(&[(2, 10, terms(0, 100)), (1, 10, terms(0, 100))])),
            2
        );
    }

    /// With factors of 0 every bid weighs the same, so the one that stands in
    /// for a failed local build is the one that pays the most.
    #[test]
    fn bids_of_no_weight_are_ranked_by_what_they_pay() {
        assert_eq!(
            chosen_builder(choose(None, &[bid(1, 3), bid(2, 9), bid(3, 5)], 0, 0)),
            2
        );
    }

    #[test]
    fn the_weighted_comparison_cannot_overflow() {
        let bids = [bid(1, u64::MAX)];
        assert!(picks_bid(choose(
            Some(&local(u128::MAX)),
            &bids,
            0,
            u64::MAX
        )));
    }

    #[test]
    fn wei_saturates_at_u128() {
        assert_eq!(wei_u128(&Uint256::from_u128(42)), 42);
        assert_eq!(wei_u128(&Uint256::from_u128(u128::MAX)), u128::MAX);
        assert_eq!(wei_u128(&Uint256::MAX), u128::MAX);
        let mut bytes = [0u8; 32];
        bytes[16] = 1;
        assert_eq!(
            wei_u128(&ethlambda_types::beacon::primitives::U256(bytes)),
            u128::MAX
        );
    }
}
