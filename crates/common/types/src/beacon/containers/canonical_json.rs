//! [`CanonicalBeaconState`]: a state's JSON with the header's cached state
//! root cleared, for [`BeaconState::canonical_json`].
//!
//! The state is serialized through its own `Serialize` impl, handed a
//! serializer that swaps one field of the outermost struct,
//! `latest_block_header`, for a copy with `state_root` zeroed. Everything
//! else, nested values included, reaches the caller's serializer untouched,
//! so the output is exactly what serializing a zeroed copy of the state would
//! produce, without copying a state that runs to hundreds of megabytes.

use serde::ser::{Error as _, Impossible, Serialize, SerializeStruct, Serializer};

use super::{BeaconBlockHeader, BeaconState};
use crate::beacon::primitives::Root;

/// The field [`ZeroedHeaderRoot`] replaces, as the fork states' derived
/// `Serialize` names it.
const LATEST_BLOCK_HEADER: &str = "latest_block_header";

/// What [`BeaconState::canonical_json`] returns: serializes as the state, with
/// `latest_block_header.state_root` zeroed while
/// [`BeaconState::has_cached_header_state_root`].
///
/// A [`BeaconState::Lean`] serializes to the same error the state's own impl
/// gives, cached root or not.
pub struct CanonicalBeaconState<'a>(pub(super) &'a BeaconState);

impl Serialize for CanonicalBeaconState<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let state = self.0;
        // Lean first: `latest_block_header` is a beacon accessor and panics on
        // it, and the state's own impl is what refuses lean.
        if matches!(state, BeaconState::Lean(_)) || !state.has_cached_header_state_root() {
            return state.serialize(serializer);
        }
        let latest_block_header = BeaconBlockHeader {
            state_root: Root::ZERO,
            ..*state.latest_block_header()
        };
        state.serialize(ZeroedHeaderRoot {
            inner: serializer,
            latest_block_header: &latest_block_header,
        })
    }
}

/// A serializer that accepts one struct, a fork's state, and forwards it to
/// `inner` with its `latest_block_header` field replaced. Anything else is an
/// error: every beacon fork's state is a struct, so reaching another method
/// would mean a variant serialized as something it is not.
struct ZeroedHeaderRoot<'a, S> {
    inner: S,
    latest_block_header: &'a BeaconBlockHeader,
}

/// The [`SerializeStruct`] half of [`ZeroedHeaderRoot`].
struct ZeroedHeaderRootStruct<'a, S> {
    inner: S,
    latest_block_header: &'a BeaconBlockHeader,
    replaced: bool,
}

const NOT_A_STATE: &str = "a beacon state serializes as a struct";

/// Defines each non-struct [`Serializer`] method as an error.
macro_rules! refuse {
    ($($method:ident($($arg:ty),*) -> $ok:ty;)+) => {
        $(fn $method(self, $(_: $arg),*) -> Result<$ok, Self::Error> {
            Err(Self::Error::custom(NOT_A_STATE))
        })+
    };
}

impl<'a, S: Serializer> Serializer for ZeroedHeaderRoot<'a, S> {
    type Ok = S::Ok;
    type Error = S::Error;
    type SerializeSeq = Impossible<S::Ok, S::Error>;
    type SerializeTuple = Impossible<S::Ok, S::Error>;
    type SerializeTupleStruct = Impossible<S::Ok, S::Error>;
    type SerializeTupleVariant = Impossible<S::Ok, S::Error>;
    type SerializeMap = Impossible<S::Ok, S::Error>;
    type SerializeStruct = ZeroedHeaderRootStruct<'a, S::SerializeStruct>;
    type SerializeStructVariant = Impossible<S::Ok, S::Error>;

    fn serialize_struct(
        self,
        name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Ok(ZeroedHeaderRootStruct {
            inner: self.inner.serialize_struct(name, len)?,
            latest_block_header: self.latest_block_header,
            replaced: false,
        })
    }

    /// The fields' own impls ask this (the quoted integers do), so it is the
    /// caller's serializer's answer, not serde's default.
    fn is_human_readable(&self) -> bool {
        self.inner.is_human_readable()
    }

    refuse! {
        serialize_bool(bool) -> S::Ok;
        serialize_i8(i8) -> S::Ok;
        serialize_i16(i16) -> S::Ok;
        serialize_i32(i32) -> S::Ok;
        serialize_i64(i64) -> S::Ok;
        serialize_u8(u8) -> S::Ok;
        serialize_u16(u16) -> S::Ok;
        serialize_u32(u32) -> S::Ok;
        serialize_u64(u64) -> S::Ok;
        serialize_f32(f32) -> S::Ok;
        serialize_f64(f64) -> S::Ok;
        serialize_char(char) -> S::Ok;
        serialize_str(&str) -> S::Ok;
        serialize_bytes(&[u8]) -> S::Ok;
        serialize_none() -> S::Ok;
        serialize_unit() -> S::Ok;
        serialize_unit_struct(&'static str) -> S::Ok;
        serialize_unit_variant(&'static str, u32, &'static str) -> S::Ok;
        serialize_seq(Option<usize>) -> Self::SerializeSeq;
        serialize_tuple(usize) -> Self::SerializeTuple;
        serialize_tuple_struct(&'static str, usize) -> Self::SerializeTupleStruct;
        serialize_tuple_variant(&'static str, u32, &'static str, usize)
            -> Self::SerializeTupleVariant;
        serialize_map(Option<usize>) -> Self::SerializeMap;
        serialize_struct_variant(&'static str, u32, &'static str, usize)
            -> Self::SerializeStructVariant;
    }

    fn serialize_some<T: ?Sized + Serialize>(self, _: &T) -> Result<S::Ok, S::Error> {
        Err(S::Error::custom(NOT_A_STATE))
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: &T,
    ) -> Result<S::Ok, S::Error> {
        Err(S::Error::custom(NOT_A_STATE))
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<S::Ok, S::Error> {
        Err(S::Error::custom(NOT_A_STATE))
    }
}

impl<S: SerializeStruct> SerializeStruct for ZeroedHeaderRootStruct<'_, S> {
    type Ok = S::Ok;
    type Error = S::Error;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), S::Error> {
        if key == LATEST_BLOCK_HEADER {
            self.replaced = true;
            self.inner.serialize_field(key, self.latest_block_header)
        } else {
            self.inner.serialize_field(key, value)
        }
    }

    fn skip_field(&mut self, key: &'static str) -> Result<(), S::Error> {
        self.inner.skip_field(key)
    }

    /// Refuses a state that never named the field: its cached root would
    /// have gone out as it was.
    fn end(self) -> Result<S::Ok, S::Error> {
        if !self.replaced {
            return Err(S::Error::custom(
                "the beacon state has no latest_block_header field",
            ));
        }
        self.inner.end()
    }
}
