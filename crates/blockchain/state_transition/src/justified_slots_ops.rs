//! Helper functions for relative-indexed JustifiedSlots operations.
//!
//! The bitlist stores justification status relative to the finalized boundary:
//! - Index 0 = finalized_slot + 1
//! - Slots ≤ finalized_slot are implicitly justified (no storage needed)

use ethlambda_types::state::JustifiedSlots;

use crate::Error;

/// Calculate relative index for a slot after finalization.
/// Returns None if slot <= finalized_slot (implicitly justified).
fn relative_index(target_slot: u64, finalized_slot: u64) -> Option<u64> {
    target_slot.checked_sub(finalized_slot)?.checked_sub(1)
}

fn out_of_range(slots: &JustifiedSlots, finalized_slot: u64, target_slot: u64) -> Error {
    Error::JustifiedSlotOutOfRange {
        slot: target_slot,
        finalized_slot,
        tracked_length: slots.len(),
    }
}

/// Check if a slot is justified (finalized slots are implicitly justified).
///
/// A slot past the finalized boundary but beyond the tracked bitlist has no
/// justification status to report. The spec surfaces that as a domain rejection
/// (leanSpec #1023, `JUSTIFIED_SLOT_OUT_OF_RANGE`) rather than reading it as
/// "not justified", so a block carrying such a vote is invalid. Callers on the
/// state transition path must propagate the error; callers that only pre-filter
/// candidate votes may treat it as "unknown, so not justified".
pub fn is_slot_justified(
    slots: &JustifiedSlots,
    finalized_slot: u64,
    target_slot: u64,
) -> Result<bool, Error> {
    // Finalized slots are implicitly justified and need no tracked bit.
    let Some(idx) = relative_index(target_slot, finalized_slot) else {
        return Ok(true);
    };
    usize::try_from(idx)
        .ok()
        .and_then(|idx| slots.get(idx))
        .ok_or_else(|| out_of_range(slots, finalized_slot, target_slot))
}

/// Mark a slot as justified. No-op if slot is finalized.
/// Returns an error if the target is outside the tracked window.
pub fn set_justified(
    slots: &mut JustifiedSlots,
    finalized_slot: u64,
    target_slot: u64,
) -> Result<(), Error> {
    let Some(idx) = relative_index(target_slot, finalized_slot) else {
        return Ok(());
    };
    let idx = usize::try_from(idx).map_err(|_| out_of_range(slots, finalized_slot, target_slot))?;
    slots
        .set(idx, true)
        .map(|_| ())
        .map_err(|_| out_of_range(slots, finalized_slot, target_slot))
}

/// Extend capacity to cover slots up to target_slot relative to finalized boundary.
/// New slots are initialized to false (unjustified).
/// Returns an error if the target exceeds the window's capacity or addressable range.
pub fn extend_to_slot(
    slots: &mut JustifiedSlots,
    finalized_slot: u64,
    target_slot: u64,
) -> Result<(), Error> {
    let Some(required_idx) = relative_index(target_slot, finalized_slot) else {
        return Ok(());
    };
    let required_capacity = required_idx
        .checked_add(1)
        .and_then(|idx| usize::try_from(idx).ok())
        .ok_or_else(|| out_of_range(slots, finalized_slot, target_slot))?;
    if slots.len() >= required_capacity {
        return Ok(());
    }
    let mut extended = JustifiedSlots::with_length(required_capacity)
        .map_err(|_| out_of_range(slots, finalized_slot, target_slot))?;
    for i in 0..slots.len() {
        if slots.get(i) == Some(true) {
            extended.set(i, true).expect("index within capacity");
        }
    }
    *slots = extended;
    Ok(())
}

/// Shift window by dropping finalized slots when finalization advances.
pub fn shift_window(slots: &mut JustifiedSlots, delta: usize) {
    if delta == 0 {
        return;
    }
    if delta >= slots.len() {
        *slots = JustifiedSlots::new();
        return;
    }
    // Create new bitlist with shifted data
    let remaining = slots.len() - delta;
    let mut new_bits = JustifiedSlots::with_length(remaining).expect("capacity limit exceeded");
    for i in 0..remaining {
        if slots.get(i + delta).unwrap_or(false) {
            new_bits.set(i, true).unwrap();
        }
    }
    *slots = new_bits;
}

#[cfg(test)]
mod tests {
    use ethlambda_types::state::HISTORICAL_ROOTS_LIMIT;

    use super::*;

    #[test]
    fn an_unrepresentable_or_unbounded_index_is_not_implicitly_justified() {
        let mut slots = JustifiedSlots::new();
        extend_to_slot(&mut slots, 0, 1).unwrap();
        set_justified(&mut slots, 0, 1).unwrap();
        let before = slots.clone();

        for result in [
            is_slot_justified(&slots, 0, u64::MAX).map(|_| ()),
            set_justified(&mut slots, 0, u64::MAX),
            extend_to_slot(&mut slots, 0, HISTORICAL_ROOTS_LIMIT as u64 + 1),
        ] {
            assert!(matches!(result, Err(Error::JustifiedSlotOutOfRange { .. })));
        }
        assert_eq!(slots, before);
        assert!(is_slot_justified(&slots, 1, 1).unwrap());
    }
}
