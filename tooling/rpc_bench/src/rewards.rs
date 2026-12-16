//! Checks of rewards answers (`/eth/v1/beacon/rewards/*`), walked without building a
//! tree: an unfiltered attestation answer has a row per validator of the registry.
//!
//! Amounts are Gwei as quoted decimals. What a block paid its proposer is unsigned and
//! must add up to its `total`; what a validator earned or lost is signed. A bare JSON
//! number, a sign where none belongs, leading zeros and an amount out of range are all
//! refused.

use std::borrow::Cow;
use std::fmt;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use crate::beacon::Shape;

/// A `uint64` as the Beacon API writes it: decimal digits without leading zeros.
fn unsigned(text: &str) -> Option<u64> {
    let canonical =
        text.bytes().all(|b| b.is_ascii_digit()) && (text == "0" || !text.starts_with('0'));
    canonical.then(|| text.parse().ok()).flatten()
}

/// An `int64` as the Beacon API writes it: an optional minus and an [`unsigned`] part
/// that is not zero then.
fn signed(text: &str) -> Option<i64> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    unsigned(digits)?;
    (digits == text || digits != "0")
        .then(|| text.parse().ok())
        .flatten()
}

/// A JSON string, borrowed from the body unless it has an escape. `Cow<str>` inside an
/// `Option` always allocates, once per row of a registry-sized answer.
struct Text<'a>(Cow<'a, str>);

impl<'de: 'a, 'a> Deserialize<'de> for Text<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TextVisitor;

        impl<'de> Visitor<'de> for TextVisitor {
            type Value = Cow<'de, str>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }

            fn visit_borrowed_str<E: de::Error>(self, text: &'de str) -> Result<Cow<'de, str>, E> {
                Ok(Cow::Borrowed(text))
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<Cow<'de, str>, E> {
                Ok(Cow::Owned(text.to_string()))
            }
        }

        let text = deserializer.deserialize_str(TextVisitor)?;
        Ok(Self(text))
    }
}

fn bad_amount(field: &str, text: &str, kind: &str) -> String {
    format!(
        "{field} is {:?}, not {kind} decimal",
        crate::beacon::truncate(text, 40)
    )
}

fn check_unsigned(field: &str, text: &str) -> Result<u64, String> {
    unsigned(text).ok_or_else(|| bad_amount(field, text, "an unsigned"))
}

fn check_signed(field: &str, text: &str) -> Result<i64, String> {
    signed(text).ok_or_else(|| bad_amount(field, text, "a signed"))
}

/// One object of an answer, checked as it is read.
trait Row<'de>: Deserialize<'de> {
    fn check(&self) -> Result<(), String>;
}

#[derive(Deserialize)]
struct BlockRewards<'a> {
    #[serde(borrow)]
    proposer_index: Text<'a>,
    #[serde(borrow)]
    total: Text<'a>,
    #[serde(borrow)]
    attestations: Text<'a>,
    #[serde(borrow)]
    sync_aggregate: Text<'a>,
    #[serde(borrow)]
    proposer_slashings: Text<'a>,
    #[serde(borrow)]
    attester_slashings: Text<'a>,
}

impl<'de> Row<'de> for BlockRewards<'de> {
    fn check(&self) -> Result<(), String> {
        check_unsigned("proposer_index", &self.proposer_index.0)?;
        let total = check_unsigned("total", &self.total.0)?;
        let mut sum = 0u64;
        for (field, amount) in [
            ("attestations", &self.attestations.0),
            ("sync_aggregate", &self.sync_aggregate.0),
            ("proposer_slashings", &self.proposer_slashings.0),
            ("attester_slashings", &self.attester_slashings.0),
        ] {
            sum = sum
                .checked_add(check_unsigned(field, amount)?)
                .ok_or("the block's components add up past a uint64")?;
        }
        if sum != total {
            return Err(format!(
                "total is {total}, but its components add up to {sum}"
            ));
        }
        Ok(())
    }
}

/// A row of `ideal_rewards`, or with `validator_index` one of `total_rewards`.
#[derive(Deserialize)]
struct AttestationRow<'a> {
    #[serde(borrow, default)]
    effective_balance: Option<Text<'a>>,
    #[serde(borrow, default)]
    validator_index: Option<Text<'a>>,
    #[serde(borrow)]
    head: Text<'a>,
    #[serde(borrow)]
    target: Text<'a>,
    #[serde(borrow)]
    source: Text<'a>,
    /// Phase0 accounting only.
    #[serde(borrow, default)]
    inclusion_delay: Option<Text<'a>>,
    #[serde(borrow)]
    inactivity: Text<'a>,
}

impl AttestationRow<'_> {
    fn check_components(&self) -> Result<(), String> {
        for (field, amount) in [
            ("head", &self.head.0),
            ("target", &self.target.0),
            ("source", &self.source.0),
            ("inactivity", &self.inactivity.0),
        ] {
            check_signed(field, amount)?;
        }
        if let Some(inclusion_delay) = &self.inclusion_delay {
            check_unsigned("inclusion_delay", &inclusion_delay.0)?;
        }
        Ok(())
    }
}

struct IdealRow<'a>(AttestationRow<'a>);

impl<'de> Deserialize<'de> for IdealRow<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        AttestationRow::deserialize(deserializer).map(Self)
    }
}

impl<'de> Row<'de> for IdealRow<'de> {
    fn check(&self) -> Result<(), String> {
        let balance = self
            .0
            .effective_balance
            .as_ref()
            .ok_or("an ideal reward has no effective_balance")?;
        check_unsigned("effective_balance", &balance.0)?;
        self.0.check_components()
    }
}

struct TotalRow<'a>(AttestationRow<'a>);

impl<'de> Deserialize<'de> for TotalRow<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        AttestationRow::deserialize(deserializer).map(Self)
    }
}

impl<'de> Row<'de> for TotalRow<'de> {
    fn check(&self) -> Result<(), String> {
        let index = self
            .0
            .validator_index
            .as_ref()
            .ok_or("a total reward has no validator_index")?;
        check_unsigned("validator_index", &index.0)?;
        self.0.check_components()
    }
}

#[derive(Deserialize)]
struct SyncRow<'a> {
    #[serde(borrow)]
    validator_index: Text<'a>,
    #[serde(borrow)]
    reward: Text<'a>,
}

impl<'de> Row<'de> for SyncRow<'de> {
    fn check(&self) -> Result<(), String> {
        check_unsigned("validator_index", &self.validator_index.0)?;
        check_signed("reward", &self.reward.0)?;
        Ok(())
    }
}

/// One checked `T`.
struct One<T>(PhantomData<T>);

impl<'de, T: Row<'de>> DeserializeSeed<'de> for One<T> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        T::deserialize(deserializer)?
            .check()
            .map_err(de::Error::custom)
    }
}

/// A list of `T`, each checked as it is read; how many there were.
struct Rows<T>(PhantomData<T>);

impl<'de, T: Row<'de>> DeserializeSeed<'de> for Rows<T> {
    type Value = usize;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<usize, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de, T: Row<'de>> Visitor<'de> for Rows<T> {
    type Value = usize;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a list of rewards")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<usize, A::Error> {
        let mut count = 0;
        while let Some(row) = seq.next_element::<T>()? {
            row.check()
                .map_err(|e| de::Error::custom(format!("row {count}: {e}")))?;
            count += 1;
        }
        Ok(count)
    }
}

/// The `data` of an attestation rewards answer; how many `total_rewards` rows it has.
struct AttestationData;

impl<'de> DeserializeSeed<'de> for AttestationData {
    type Value = usize;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<usize, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for AttestationData {
    type Value = usize;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ideal_rewards and total_rewards")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<usize, A::Error> {
        let mut ideal = None;
        let mut total = None;
        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            match key.as_ref() {
                "ideal_rewards" => {
                    ideal = Some(map.next_value_seed(Rows::<IdealRow<'de>>(PhantomData))?);
                }
                "total_rewards" => {
                    total = Some(map.next_value_seed(Rows::<TotalRow<'de>>(PhantomData))?);
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        ideal.ok_or_else(|| de::Error::missing_field("ideal_rewards"))?;
        total.ok_or_else(|| de::Error::missing_field("total_rewards"))
    }
}

/// Runs a seed on the `data` member of the response envelope, which must also
/// carry `execution_optimistic` and `finalized`, once each, as booleans:
/// whichever they say, since both change between two requests.
struct Envelope<S>(S);

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Envelope<S> {
    type Value = S::Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<S::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de, S: DeserializeSeed<'de>> Visitor<'de> for Envelope<S> {
    type Value = S::Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a rewards response")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<S::Value, A::Error> {
        let mut seed = Some(self.0);
        let mut data = None;
        let mut execution_optimistic = None;
        let mut finalized = None;
        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            match key.as_ref() {
                "data" => {
                    let seed = seed
                        .take()
                        .ok_or_else(|| de::Error::duplicate_field("data"))?;
                    data = Some(map.next_value_seed(seed)?);
                }
                "execution_optimistic" => {
                    if execution_optimistic
                        .replace(map.next_value::<bool>()?)
                        .is_some()
                    {
                        return Err(de::Error::duplicate_field("execution_optimistic"));
                    }
                }
                "finalized" => {
                    if finalized.replace(map.next_value::<bool>()?).is_some() {
                        return Err(de::Error::duplicate_field("finalized"));
                    }
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        execution_optimistic.ok_or_else(|| de::Error::missing_field("execution_optimistic"))?;
        finalized.ok_or_else(|| de::Error::missing_field("finalized"))?;
        data.ok_or_else(|| de::Error::missing_field("data"))
    }
}

fn walk<'de, S: DeserializeSeed<'de>>(seed: S, body: &'de [u8]) -> Result<S::Value, String> {
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let value = Envelope(seed)
        .deserialize(&mut deserializer)
        .map_err(|e| e.to_string())?;
    deserializer.end().map_err(|e| e.to_string())?;
    Ok(value)
}

/// Checks a rewards answer: how many reward rows it carries, `None` for a block's, which
/// has none, or what is wrong with it.
pub fn check(shape: Shape, body: &[u8]) -> Result<Option<usize>, String> {
    match shape {
        Shape::BlockRewards => {
            walk(One::<BlockRewards>(PhantomData), body)?;
            Ok(None)
        }
        Shape::AttestationRewards => walk(AttestationData, body).map(Some),
        Shape::SyncCommitteeRewards => walk(Rows::<SyncRow>(PhantomData), body).map(Some),
        other => Err(format!("{other:?} is not a rewards answer")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn block(total: &str, attestations: &str, sync: &str) -> Value {
        json!({
            "execution_optimistic": false,
            "finalized": true,
            "data": {
                "proposer_index": "123",
                "total": total,
                "attestations": attestations,
                "sync_aggregate": sync,
                "proposer_slashings": "0",
                "attester_slashings": "7",
            }
        })
    }

    fn check_json(shape: Shape, body: &Value) -> Result<Option<usize>, String> {
        check(shape, body.to_string().as_bytes())
    }

    #[test]
    fn decimals_are_canonical() {
        assert_eq!(unsigned("0"), Some(0));
        assert_eq!(unsigned("18446744073709551615"), Some(u64::MAX));
        assert_eq!(signed("-9223372036854775808"), Some(i64::MIN));
        assert_eq!(signed("42"), Some(42));
        for bad in [
            "",
            "00",
            "01",
            "+1",
            "-1",
            " 1",
            "1 ",
            "1.0",
            "0x1",
            "18446744073709551616",
        ] {
            assert_eq!(unsigned(bad), None, "{bad:?}");
        }
        for bad in [
            "",
            "-",
            "-0",
            "--1",
            "+5",
            "-01",
            "9223372036854775808",
            "1e3",
        ] {
            assert_eq!(signed(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_blocks_components_add_up_to_its_total() {
        assert_eq!(
            check_json(Shape::BlockRewards, &block("1594728", "1377", "1593344")),
            Ok(None)
        );
        let off = check_json(Shape::BlockRewards, &block("1594729", "1377", "1593344"));
        assert!(
            off.as_ref().unwrap_err().contains("add up to 1594728"),
            "{off:?}"
        );
        // A component of a block is never negative, nor a bare number.
        assert!(check_json(Shape::BlockRewards, &block("7", "-1", "1")).is_err());
        let mut bare = block("7", "0", "0");
        bare["data"]["total"] = json!(7);
        assert!(check_json(Shape::BlockRewards, &bare).is_err());
        let overflow = block("7", &u64::MAX.to_string(), "1");
        let error = check_json(Shape::BlockRewards, &overflow).unwrap_err();
        assert!(error.contains("past a uint64"), "{error}");
        let mut missing = block("7", "0", "0");
        missing["data"].as_object_mut().unwrap().remove("total");
        assert!(check_json(Shape::BlockRewards, &missing).is_err());
        assert!(check_json(Shape::BlockRewards, &json!({"x": 1})).is_err());
    }

    fn attestation_rewards(rows: Value) -> Value {
        json!({
            "execution_optimistic": false,
            "finalized": true,
            "data": {
                "ideal_rewards": [
                    {"effective_balance": "1000000000", "head": "78", "target": "145",
                     "source": "78", "inactivity": "0"},
                    {"effective_balance": "2000000000", "head": "156", "target": "290",
                     "source": "156", "inactivity": "0"},
                ],
                "total_rewards": rows,
            }
        })
    }

    #[test]
    fn attestation_rows_are_counted_and_their_components_signed() {
        let row = json!({"validator_index": "42", "head": "0", "target": "-4641",
                         "source": "-2499", "inactivity": "-12"});
        let body = attestation_rewards(json!([row, row.clone()]));
        assert_eq!(check_json(Shape::AttestationRewards, &body), Ok(Some(2)));
        assert_eq!(
            check_json(Shape::AttestationRewards, &attestation_rewards(json!([]))),
            Ok(Some(0))
        );
        // Phase0 rows add an inclusion delay.
        let mut phase0 = row.clone();
        phase0["inclusion_delay"] = json!("17");
        let body = attestation_rewards(json!([phase0.clone()]));
        assert_eq!(check_json(Shape::AttestationRewards, &body), Ok(Some(1)));
        phase0["inclusion_delay"] = json!("-17");
        let body = attestation_rewards(json!([phase0]));
        assert!(check_json(Shape::AttestationRewards, &body).is_err());
        for (field, bad) in [
            ("head", json!("+1")),
            ("target", json!(1)),
            ("source", json!("01")),
            ("inactivity", json!("-0")),
            ("validator_index", json!("-42")),
        ] {
            let mut row = row.clone();
            row[field] = bad;
            let error = check_json(
                Shape::AttestationRewards,
                &attestation_rewards(json!([row])),
            )
            .unwrap_err();
            assert!(
                error.contains("row 0") || error.contains("invalid type"),
                "{error}"
            );
        }
        let mut nameless = row.clone();
        nameless.as_object_mut().unwrap().remove("validator_index");
        let error = check_json(
            Shape::AttestationRewards,
            &attestation_rewards(json!([nameless])),
        )
        .unwrap_err();
        assert!(error.contains("no validator_index"), "{error}");
        let mut unflagged = attestation_rewards(json!([]));
        unflagged.as_object_mut().unwrap().remove("finalized");
        let error = check_json(Shape::AttestationRewards, &unflagged).unwrap_err();
        assert!(error.contains("finalized"), "{error}");
        let mut half = attestation_rewards(json!([]));
        half["data"]
            .as_object_mut()
            .unwrap()
            .remove("ideal_rewards");
        let error = check_json(Shape::AttestationRewards, &half).unwrap_err();
        assert!(error.contains("ideal_rewards"), "{error}");
    }

    #[test]
    fn sync_committee_rows_carry_a_signed_reward() {
        let body = json!({"execution_optimistic": false, "finalized": false, "data": [
            {"validator_index": "1", "reward": "-21789"},
            {"validator_index": "2", "reward": "0"},
        ]});
        assert_eq!(check_json(Shape::SyncCommitteeRewards, &body), Ok(Some(2)));
        let flagged =
            |data: Value| json!({"execution_optimistic": true, "finalized": false, "data": data});
        assert_eq!(
            check_json(Shape::SyncCommitteeRewards, &flagged(json!([]))),
            Ok(Some(0))
        );
        assert!(check_json(Shape::SyncCommitteeRewards, &flagged(json!({}))).is_err());
        let unquoted = flagged(json!([{"validator_index": "1", "reward": 5}]));
        assert!(check_json(Shape::SyncCommitteeRewards, &unquoted).is_err());
        let trailing = br#"{"execution_optimistic":false,"finalized":true,"data":[]} x"#;
        assert!(check(Shape::SyncCommitteeRewards, trailing).is_err());
        assert!(check(Shape::Object, br#"{"data":[]}"#).is_err());
    }

    /// Every rewards answer carries both flags, once each and as booleans,
    /// whichever their values.
    #[test]
    fn the_envelope_flags_are_booleans_given_once() {
        let rows = r#""data":[]"#;
        for flags in [
            r#""execution_optimistic":false,"finalized":false"#,
            r#""execution_optimistic":true,"finalized":true"#,
            r#""finalized":false,"execution_optimistic":true"#,
        ] {
            let body = format!("{{{flags},{rows}}}");
            assert_eq!(
                check(Shape::SyncCommitteeRewards, body.as_bytes()),
                Ok(Some(0)),
                "{flags}"
            );
        }
        for (flags, wrong) in [
            (r#""finalized":true"#, "execution_optimistic"),
            (r#""execution_optimistic":false"#, "finalized"),
            ("", "execution_optimistic"),
            (
                r#""execution_optimistic":"false","finalized":true"#,
                "invalid type",
            ),
            (
                r#""execution_optimistic":false,"finalized":1"#,
                "invalid type",
            ),
            (
                r#""execution_optimistic":false,"finalized":null"#,
                "invalid type",
            ),
            (
                r#""execution_optimistic":false,"finalized":true,"finalized":true"#,
                "duplicate field `finalized`",
            ),
            (
                r#""execution_optimistic":false,"execution_optimistic":true,"finalized":true"#,
                "duplicate field `execution_optimistic`",
            ),
        ] {
            let separator = if flags.is_empty() { "" } else { "," };
            let body = format!("{{{flags}{separator}{rows}}}");
            let error = check(Shape::SyncCommitteeRewards, body.as_bytes()).unwrap_err();
            assert!(error.contains(wrong), "{flags}: {error}");
        }
        let block = r#"{"finalized":true,"data":{"proposer_index":"1","total":"0","attestations":"0","sync_aggregate":"0","proposer_slashings":"0","attester_slashings":"0"}}"#;
        let error = check(Shape::BlockRewards, block.as_bytes()).unwrap_err();
        assert!(error.contains("execution_optimistic"), "{error}");
    }
}
