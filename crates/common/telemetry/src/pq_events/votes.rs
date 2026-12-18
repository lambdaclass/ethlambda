//! What the two CL vote profiles share (`cl-attestation`, `cl-ptc`): the vote
//! slot sampling policy (`spec/cl.md`, "Vote slot sampling") and the bounded
//! first-receipt pool (`spec/cl.md`, "Observation windows"). Each profile
//! keeps a policy and a pool of its own, with its own window and key budget.

use std::{
    collections::{HashMap, VecDeque},
    hash::Hash,
    sync::atomic::{AtomicU64, Ordering},
};

use serde_json::{Value, json};

/// The longest epoch the sampling options support, in slots.
pub const MAX_SLOTS_PER_EPOCH: u64 = 64;

// ---------------------------------------------------------------------------
// Sampling
// ---------------------------------------------------------------------------

/// The effective vote slot sampling policy: the slot positions within an
/// epoch whose votes are measured. The errors name no option: the caller
/// says which one it checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sampling {
    slots_per_epoch: u64,
    positions: Vec<u64>,
    /// Bit `p` set when position `p` is measured.
    mask: u64,
}

impl Sampling {
    /// The policy for `positions` (every slot when `None`), checked against
    /// the network's epoch length.
    pub fn new(slots_per_epoch: u64, positions: Option<&[u64]>) -> Result<Self, String> {
        if !(1..=MAX_SLOTS_PER_EPOCH).contains(&slots_per_epoch) {
            return Err(format!(
                "slot sampling supports epochs of 1 to {MAX_SLOTS_PER_EPOCH} slots, not {slots_per_epoch}"
            ));
        }
        let positions: Vec<u64> = match positions {
            None => (0..slots_per_epoch).collect(),
            Some(positions) => {
                let mut sorted = positions.to_vec();
                sorted.sort_unstable();
                if sorted.is_empty() {
                    return Err("no slot position is listed".into());
                }
                if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
                    return Err("a slot position is repeated".into());
                }
                if let Some(position) = sorted.iter().find(|p| **p >= slots_per_epoch) {
                    return Err(format!(
                        "slot position {position} is outside 0..{}",
                        slots_per_epoch - 1
                    ));
                }
                sorted
            }
        };
        let mask = positions.iter().fold(0_u64, |mask, p| mask | (1 << p));
        Ok(Self {
            slots_per_epoch,
            positions,
            mask,
        })
    }

    /// Whether a vote for `slot` is measured: `slot % slots_per_epoch` is a
    /// sampled position, read from the vote's own slot, late or not.
    #[inline]
    pub fn measures(&self, slot: u64) -> bool {
        self.mask & (1 << (slot % self.slots_per_epoch)) != 0
    }

    pub fn slots_per_epoch(&self) -> u64 {
        self.slots_per_epoch
    }

    pub fn positions(&self) -> &[u64] {
        &self.positions
    }

    /// The context's declaration of this policy (`attestation_sampling`,
    /// `ptc_sampling`).
    pub(crate) fn to_json(&self) -> Value {
        json!({ "slots_per_epoch": self.slots_per_epoch, "slot_positions": self.positions })
    }
}

/// Parse a slot sampling option's value: comma-separated zero-based slot
/// positions in ASCII decimal (leading zeros allowed; no signs, whitespace or
/// empty items), each position once. The range check needs the network's
/// epoch length and is [`Sampling::new`]'s.
pub fn parse_slot_positions(value: &str) -> Result<Vec<u64>, String> {
    let mut positions = Vec::new();
    for item in value.split(',') {
        if item.is_empty() || !item.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(
                "takes comma-separated decimal slot positions (no signs, whitespace or empty items)"
                    .into(),
            );
        }
        let digits = item.trim_start_matches('0');
        // Wider than any supported position: refuse before parsing.
        if digits.len() > 2 {
            return Err(format!(
                "slot position {item} is outside any supported epoch"
            ));
        }
        let position: u64 = if digits.is_empty() {
            0
        } else {
            digits.parse().map_err(|_| "invalid slot position")?
        };
        if positions.contains(&position) {
            return Err(format!("slot position {position} is repeated"));
        }
        positions.push(position);
    }
    positions.sort_unstable();
    Ok(positions)
}

// ---------------------------------------------------------------------------
// Receipt pool
// ---------------------------------------------------------------------------

pub(super) enum Entry {
    Observed { first_slot: u64 },
    Suppressed { expires_at_slot: u64 },
}

/// What [`Pool::observe`] made of a delivery.
pub(super) enum Observed {
    /// A first observation: its receipt is emitted.
    New,
    /// A copy within the first observation's window.
    Bound,
    /// Recorded, but its receipt withheld: tracking was incomplete for its
    /// window, or the key was suppressed.
    Withheld,
    /// The pool is full: nothing recorded.
    TrackingLost,
}

/// A profile's first-receipt pool: `CAPACITY` keys at most, recovery markers
/// included, each live for `WINDOW` receiver slots from its first
/// observation.
pub(super) struct Pool<K, const CAPACITY: usize, const WINDOW: u64> {
    pub(super) observations: HashMap<K, Entry>,
    retirement: VecDeque<(u64, K)>,
}

impl<K, const CAPACITY: usize, const WINDOW: u64> Default for Pool<K, CAPACITY, WINDOW> {
    fn default() -> Self {
        Self {
            observations: HashMap::new(),
            retirement: VecDeque::new(),
        }
    }
}

impl<K: Clone + Eq + Hash, const CAPACITY: usize, const WINDOW: u64> Pool<K, CAPACITY, WINDOW> {
    fn expires_at_slot(entry: &Entry) -> u64 {
        match entry {
            Entry::Observed { first_slot } => first_slot.saturating_add(WINDOW),
            Entry::Suppressed { expires_at_slot } => *expires_at_slot,
        }
    }

    /// Retire every entry whose window ended by the receiver's `slot`.
    pub(super) fn retire(&mut self, slot: u64) {
        while let Some((expires, _)) = self.retirement.front() {
            if *expires > slot {
                break;
            }
            let (expires, key) = self.retirement.pop_front().expect("front was Some");
            if self
                .observations
                .get(&key)
                .is_some_and(|entry| Self::expires_at_slot(entry) == expires)
            {
                self.observations.remove(&key);
            }
        }
    }

    fn push_retirement(&mut self, expires_at_slot: u64, key: K) {
        self.retirement.push_back((expires_at_slot, key));
        if self.retirement.len() > 2 * CAPACITY {
            let observations = &self.observations;
            self.retirement.retain(|(expires, key)| {
                observations
                    .get(key)
                    .is_some_and(|entry| Self::expires_at_slot(entry) == *expires)
            });
        }
    }

    /// `observe_delivery` (`tools/reference/cl_lifecycle.py`) for this pool:
    /// a delivery of `key` at the receiver's `slot`. `loss_until` is the
    /// receiver slot tracking stays incomplete until.
    pub(super) fn observe(&mut self, loss_until: &AtomicU64, key: K, slot: u64) -> Observed {
        let prior = self.observations.get(&key);
        if let Some(Entry::Observed { first_slot }) = prior
            && slot >= *first_slot
            && slot < first_slot.saturating_add(WINDOW)
        {
            return Observed::Bound;
        }
        let suppressed =
            matches!(prior, Some(Entry::Suppressed { expires_at_slot }) if slot < *expires_at_slot);
        let queued_expiry = prior.map(Self::expires_at_slot);
        let expires_at_slot = slot.saturating_add(WINDOW);
        if prior.is_none() && self.observations.len() >= CAPACITY {
            loss_until.fetch_max(expires_at_slot, Ordering::Relaxed);
            return Observed::TrackingLost;
        }
        let incomplete = slot < loss_until.load(Ordering::Relaxed);
        if incomplete || suppressed {
            self.observations
                .insert(key.clone(), Entry::Suppressed { expires_at_slot });
            if queued_expiry != Some(expires_at_slot) {
                self.push_retirement(expires_at_slot, key);
            }
            return Observed::Withheld;
        }
        self.observations
            .insert(key.clone(), Entry::Observed { first_slot: slot });
        if queued_expiry != Some(expires_at_slot) {
            self.push_retirement(expires_at_slot, key);
        }
        Observed::New
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_positions_parse_strictly() {
        assert_eq!(
            parse_slot_positions("24,04,16,8").unwrap(),
            vec![4, 8, 16, 24]
        );
        assert_eq!(parse_slot_positions("0").unwrap(), vec![0]);
        assert_eq!(parse_slot_positions("000063").unwrap(), vec![63]);
        for bad in [
            "", ",", "4,", ",4", "4,,8", " 4", "4 ", "+4", "-4", "4,04", "a", "4;8", "999", "0x4",
            "4.0",
        ] {
            assert!(parse_slot_positions(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn sampling_checks_the_epoch_and_reads_the_votes_own_slot() {
        let all = Sampling::new(32, None).unwrap();
        assert_eq!(all.positions().len(), 32);
        assert!((0..96).all(|slot| all.measures(slot)));

        let some = Sampling::new(32, Some(&[24, 4, 16, 8])).unwrap();
        assert_eq!(some.positions(), &[4, 8, 16, 24]);
        // A late vote is judged by its own slot, across epoch boundaries.
        assert!(some.measures(36));
        assert!(!some.measures(37));
        assert!(some.measures(32 * 1000 + 24));

        assert!(Sampling::new(32, Some(&[32])).is_err());
        assert!(Sampling::new(32, Some(&[])).is_err());
        assert!(Sampling::new(32, Some(&[4, 4])).is_err());
        assert!(Sampling::new(0, None).is_err());
        assert!(Sampling::new(65, None).is_err());
        assert_eq!(Sampling::new(64, Some(&[63])).unwrap().positions(), &[63]);
        assert_eq!(
            some.to_json(),
            json!({ "slots_per_epoch": 32, "slot_positions": [4, 8, 16, 24] })
        );
    }

    /// The window and the key budget are each pool's own.
    #[test]
    fn a_pool_keeps_its_own_window_and_budget() {
        let mut pool = Pool::<u8, 2, 3>::default();
        let loss = AtomicU64::new(0);
        assert!(matches!(pool.observe(&loss, 1, 10), Observed::New));
        assert!(matches!(pool.observe(&loss, 1, 12), Observed::Bound));
        assert!(matches!(pool.observe(&loss, 2, 10), Observed::New));
        assert!(matches!(pool.observe(&loss, 3, 10), Observed::TrackingLost));
        assert_eq!(loss.load(Ordering::Relaxed), 13);
        pool.retire(13);
        assert!(pool.observations.is_empty());
        assert!(matches!(pool.observe(&loss, 1, 13), Observed::New));
    }
}
