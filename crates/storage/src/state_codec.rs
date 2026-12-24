//! The tagged state codecs shared by [`crate::store`] and [`crate::state_writer`].
//!
//! `store.rs` and `state_writer.rs` had begun importing from each other, and
//! the read path landing next would have added several more edges in one
//! direction. These three functions are what both sides actually share, and
//! they depend on nothing in either: [`BeaconState`], [`ForkName`], and SSZ.
//!
//! The equivalent tagged codec for signed beacon blocks,
//! `encode_beacon_block_value`/`try_decode_beacon_block_value`, stayed in
//! `store.rs`: it was the import cycle that forced this split, and nothing
//! outside `store.rs` reads or writes a block value, so there was no cycle to
//! break there.

use ethlambda_types::{
    beacon::{containers::BeaconState, fork::ForkName},
    state::State,
};

/// Encodes a `States` value: the state's fork selector, then the variant's own
/// SSZ.
///
/// The tag is what lets one table hold both a lean `State` and a beacon
/// `BeaconState` without the reader having to already know which it is. Note
/// [`ForkName::Lean`]'s selector is not a variant index, so the byte must go
/// back through [`ForkName::from_selector`] rather than being cast.
pub(crate) fn encode_state_value(state: &BeaconState) -> Vec<u8> {
    // Encoded straight into the tagged buffer: the state writer runs this on
    // every import, and a separate `Vec` would hold two copies of a mainnet
    // state at once. `ssz_append` reserves its own room past the tag.
    let mut bytes = vec![state.fork_name().selector()];
    state.ssz_append(&mut bytes);
    bytes
}

/// The inverse of [`encode_state_value`].
///
/// `Err` names what is wrong with a value this build cannot tag-decode.
/// [`Store::from_db_state`](crate::store::Store::from_db_state) has already
/// rejected a directory of the wrong format version, so anything failing
/// here is corruption rather than an old database. The caller knows which
/// root it was reading and turns this into
/// [`Error::CorruptState`](crate::error::Error::CorruptState).
pub(crate) fn decode_state_value(bytes: &[u8]) -> Result<BeaconState, String> {
    let (tag, ssz) = bytes.split_first().ok_or("the value is empty")?;
    let fork =
        ForkName::from_selector(*tag).ok_or_else(|| format!("unknown fork selector {tag}"))?;
    BeaconState::from_ssz(fork, ssz).map_err(|err| format!("not a valid {fork} state: {err}"))
}

/// The slot of a beacon `States` value, read at its fixed offset without
/// decoding the state. `None` for a value that is not a tagged beacon state.
pub(crate) fn snapshot_state_slot(bytes: &[u8]) -> Option<u64> {
    let (tag, ssz) = bytes.split_first()?;
    match ForkName::from_selector(*tag)? {
        ForkName::Lean => None,
        _ => BeaconState::slot_from_ssz(ssz).ok(),
    }
}

/// [`decode_state_value`] for the lean reader, which has no beacon shape to do
/// anything with: a beacon value in a lean directory is as corrupt as one
/// that does not decode, since a data directory holds one chain.
pub(crate) fn decode_lean_state_value(bytes: &[u8]) -> Result<State, String> {
    match decode_state_value(bytes)? {
        BeaconState::Lean(state) => Ok(state),
        beacon => Err(format!(
            "a {} state in a lean directory",
            beacon.fork_name()
        )),
    }
}

/// [`decode_state_value`] for the beacon reader: the mirror of
/// [`decode_lean_state_value`]. A lean state decodes, but every beacon
/// accessor panics on one, so a beacon directory's reader refuses it here.
pub(crate) fn decode_beacon_state_value(bytes: &[u8]) -> Result<BeaconState, String> {
    match decode_state_value(bytes)? {
        BeaconState::Lean(_) => Err("a lean state in a beacon directory".to_owned()),
        beacon => Ok(beacon),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tagged_state_value_round_trips() {
        let state = BeaconState::Lean(State::from_genesis(7, vec![]));
        let bytes = encode_state_value(&state);
        assert_eq!(decode_state_value(&bytes), Ok(state));
    }

    #[test]
    fn a_beacon_state_value_is_its_tag_then_its_ssz_in_one_buffer() {
        let electra = crate::beacon_state_delta::tests::electra_state_with_validators(64);
        let state = BeaconState::Electra(electra);
        let bytes = encode_state_value(&state);

        assert_eq!(bytes[0], ForkName::Electra.selector());
        assert_eq!(bytes[1..], state.to_ssz());
        // The buffer holds `ssz_append`'s headroom, so the encoding went into
        // it directly rather than being made apart and copied in (which would
        // size it to the encoding alone). That the headroom suffices, so the
        // append never regrows the buffer, is state_transition's
        // `ssz_append_never_regrows_a_buffer_with_its_capacity_to_spare`.
        let tag_and_headroom = 1 + state.ssz_append_capacity();
        assert!(
            bytes.capacity() >= tag_and_headroom,
            "the encoding was not appended in place"
        );
        assert_eq!(decode_state_value(&bytes), Ok(state));
    }

    #[test]
    fn the_selector_is_not_a_dense_index() {
        // ForkName::Lean is 255 so that beacon forks after fulu keep taking the
        // next free value. A reader that treated the tag as a variant index
        // would decode a lean state as phase0-shaped, so this pins the round
        // trip through from_selector rather than the raw byte.
        assert_eq!(ForkName::Lean.selector(), 255);
        assert_eq!(
            ForkName::from_selector(ForkName::Lean.selector()),
            Some(ForkName::Lean)
        );
    }
}
