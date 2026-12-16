//! The lists of validator ids a `POST` body names, parsed as they are read.
//!
//! A body can name the whole registry. Each id becomes a [`ValidatorId`] (an
//! index or a key, held in place) as the parser reaches it, with no string kept
//! for it, and all of it runs in the one blocking job that reads the body.

use std::borrow::Cow;

use serde::{
    Deserialize, Deserializer,
    de::{SeqAccess, Visitor},
};

use super::{ApiError, states::ValidatorId};

/// An id as the body spells it: borrowed from the body unless the JSON string
/// has an escape in it.
#[derive(Deserialize)]
struct Spelled<'a>(#[serde(borrow)] Cow<'a, str>);

/// A list of ids. A string that is no id does not fail the parse, which could
/// not say what was wrong with it, and is reported by [`Self::into_ids`].
#[derive(Debug, Default)]
pub(crate) struct IdList {
    ids: Vec<ValidatorId>,
    has_malformed: bool,
}

impl IdList {
    fn push(&mut self, spelled: &str) {
        match ValidatorId::parse(spelled) {
            Ok(id) if !self.has_malformed => self.ids.push(id),
            Ok(_) => {}
            Err(_) => {
                self.has_malformed = true;
                // Refused whatever follows, so none of it is worth holding.
                self.ids = Vec::new();
            }
        }
    }

    /// The ids, in the order the body names them, or a `400` when any of its
    /// strings is not one.
    pub(crate) fn into_ids(self) -> Result<Vec<ValidatorId>, ApiError> {
        if self.has_malformed {
            Err(ApiError::BadRequest("invalid validator id"))
        } else {
            Ok(self.ids)
        }
    }
}

impl<'de> Deserialize<'de> for IdList {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut list = Self::default();
        deserializer.deserialize_seq(EachId(|spelled: Cow<'de, str>| list.push(&spelled)))?;
        Ok(list)
    }
}

/// Hands each string of an array to the closure. Anything else in the array, a
/// `null` or a number among them, fails the parse.
struct EachId<F>(F);

impl<'de, F: FnMut(Cow<'de, str>)> Visitor<'de> for EachId<F> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an array of validator ids")
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut ids: A) -> Result<(), A::Error> {
        while let Some(Spelled(id)) = ids.next_element()? {
            (self.0)(id);
        }
        Ok(())
    }
}

const NOT_AN_ARRAY: ApiError =
    ApiError::BadRequest("the body must be a JSON array of validator ids");

/// Whether `body` is nothing but JSON's whitespace (RFC 8259: space, tab,
/// line feed, carriage return). Not `u8::is_ascii_whitespace`, which takes a
/// form feed too: a body of one is not JSON, and must be a `400` rather than
/// an empty list.
fn is_blank(body: &[u8]) -> bool {
    body.iter()
        .all(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
}

/// The ids a body names: none for an absent or empty body and for `[]`.
pub(crate) fn parse_ids(body: &[u8]) -> Result<Vec<ValidatorId>, ApiError> {
    if is_blank(body) {
        return Ok(Vec::new());
    }
    let list: IdList = serde_json::from_slice(body).map_err(|_| NOT_AN_ARRAY)?;
    list.into_ids()
}

/// [`parse_ids`] for a body whose schema has `uniqueItems`: the same string
/// twice is a `400`. Two strings naming one validator are not the same item,
/// and the validator is answered for once.
pub(crate) fn parse_unique_ids<'body>(body: &'body [u8]) -> Result<Vec<ValidatorId>, ApiError> {
    if is_blank(body) {
        return Ok(Vec::new());
    }
    let mut list = IdList::default();
    let mut spellings = Vec::new();
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    (&mut deserializer)
        .deserialize_seq(EachId(|spelled: Cow<'body, str>| {
            list.push(&spelled);
            spellings.push(spelled);
        }))
        .and_then(|()| deserializer.end())
        .map_err(|_| NOT_AN_ARRAY)?;
    let ids = list.into_ids()?;
    spellings.sort_unstable();
    if spellings.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(ApiError::BadRequest("a validator id is given twice"));
    }
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethlambda_types::beacon::primitives::BlsPubkey;

    type Parse = fn(&[u8]) -> Result<Vec<ValidatorId>, ApiError>;
    const BOTH: [Parse; 2] = [parse_ids, parse_unique_ids];

    #[test]
    fn an_absent_or_empty_list_names_nobody() {
        for parse in BOTH {
            for body in ["", " \n\t\r", "[]", " [ ] ", "\r\n[\t]\n"] {
                assert!(parse(body.as_bytes()).unwrap().is_empty(), "{body:?}");
            }
        }
    }

    /// Only JSON's own whitespace is blank. A form feed, which
    /// `u8::is_ascii_whitespace` takes for whitespace, and a vertical tab, which
    /// it does not, are no JSON, alone or around a list.
    #[test]
    fn only_json_whitespace_is_blank() {
        for parse in BOTH {
            for body in [
                &b"\x0c"[..],
                b"\x0b",
                b" \x0c ",
                b"\x0c[]",
                b"[]\x0b",
                b"[\x0c]",
                b"\xa0",
            ] {
                let refused = parse(body);
                assert!(
                    matches!(refused, Err(ApiError::BadRequest(_))),
                    "{body:?}: {refused:?}"
                );
            }
        }
    }

    #[test]
    fn indices_and_keys_parse_in_the_order_given() {
        let key = format!("0x{}", "aB".repeat(48));
        // The last one spells `7` with an escape.
        let body = format!(r#"["5", "{key}", "0", "18446744073709551615", "7"]"#);
        let expected = [
            ValidatorId::Index(5),
            ValidatorId::Pubkey(BlsPubkey([0xab; 48])),
            ValidatorId::Index(0),
            ValidatorId::Index(u64::MAX),
            ValidatorId::Index(7),
        ];
        for parse in BOTH {
            assert_eq!(parse(body.as_bytes()).unwrap(), expected);
        }
    }

    #[test]
    fn anything_but_an_array_of_ids_is_a_400() {
        let long_key = format!(r#"["0x{}"]"#, "ab".repeat(49));
        for parse in BOTH {
            for body in [
                "null",
                "{}",
                r#""1""#,
                "1",
                "[1]",
                "[null]",
                r#"[["1"]]"#,
                r#"["1""#,
                r#"["1"] x"#,
                r#"["1",]"#,
                r#"[""]"#,
                r#"["-1"]"#,
                r#"["+1"]"#,
                r#"[" 1"]"#,
                r#"["1.0"]"#,
                r#"["1e3"]"#,
                r#"["18446744073709551616"]"#,
                r#"["0x"]"#,
                r#"["0xab"]"#,
                r#"["٣"]"#,
                r#"["1", "head", "2"]"#,
                &long_key,
            ] {
                let refused = parse(body.as_bytes());
                assert!(
                    matches!(refused, Err(ApiError::BadRequest(_))),
                    "{body}: {refused:?}"
                );
            }
            let not_utf8 = parse(b"[\"\xff\"]");
            assert!(matches!(not_utf8, Err(ApiError::BadRequest(_))));
        }
    }

    /// Only the same string is a repeat: one validator spelled two ways is two
    /// items, and the list that does not ask for uniqueness takes either.
    #[test]
    fn the_same_string_twice_is_refused_where_items_are_unique() {
        let key = "ab".repeat(48);
        let repeated = [
            r#"["1","2","1"]"#.to_owned(),
            r#"["1","1"]"#.to_owned(),
            format!(r#"["0x{key}","0x{key}"]"#),
        ];
        for body in &repeated {
            assert!(parse_unique_ids(body.as_bytes()).is_err(), "{body}");
            assert_eq!(parse_ids(body.as_bytes()).unwrap().len(), {
                body.matches(',').count() + 1
            });
        }
        for body in [
            r#"["1","01"]"#.to_owned(),
            format!(r#"["0x{key}","0x{}"]"#, key.to_uppercase()),
        ] {
            assert_eq!(parse_unique_ids(body.as_bytes()).unwrap().len(), 2);
        }
    }
}
