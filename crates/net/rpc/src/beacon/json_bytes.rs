//! JSON written as bytes, for the bodies whose every value is text JSON never
//! escapes: quoted decimal integers, `0x` hex, booleans, and key and status
//! names made of ASCII letters and underscores.
//!
//! The registry-sized bodies (`validators`, `committees`) are millions of such
//! values. serde_json writes each string through its escape check and each
//! integer through a `Display` adapter (`collect_str`), which is most of what
//! encoding those bodies costs; appending the bytes is what is left once
//! neither is needed. The writers are only used for schemas fixed here, and
//! each caller has a test holding its output byte for byte to the serde_json
//! encoding of the typed structure it replaces.

use ethlambda_types::beacon::serde_helpers::encode_hex_lower;

/// The two decimal digits of every number below 100, `00` through `99`.
const DECIMAL_PAIRS: [u8; 200] = {
    let mut pairs = [0u8; 200];
    let mut n = 0;
    while n < 100 {
        pairs[2 * n] = b'0' + (n / 10) as u8;
        pairs[2 * n + 1] = b'0' + (n % 10) as u8;
        n += 1;
    }
    pairs
};

/// The most decimal digits a `u64` has (`u64::MAX`).
const U64_DIGITS: usize = 20;

/// A stack buffer one quoted `u64` list element fits in: a comma, the opening
/// quote, the digits and the closing quote.
type ElementBuffer = [u8; U64_DIGITS + 3];

/// Writes `value` in decimal into `buffer`, its last digit at `end - 1`, and
/// returns where its first digit is: two digits per division, right to left.
/// `end` leaves room for [`U64_DIGITS`] before it in every caller.
fn write_digits(buffer: &mut ElementBuffer, end: usize, mut value: u64) -> usize {
    let mut start = end;
    while value >= 100 {
        let pair = (value % 100) as usize * 2;
        value /= 100;
        start -= 2;
        buffer[start..start + 2].copy_from_slice(&DECIMAL_PAIRS[pair..pair + 2]);
    }
    if value >= 10 {
        let pair = value as usize * 2;
        start -= 2;
        buffer[start..start + 2].copy_from_slice(&DECIMAL_PAIRS[pair..pair + 2]);
    } else {
        start -= 1;
        buffer[start] = b'0' + value as u8;
    }
    start
}

/// Appends `value` as the Beacon API writes every integer: a quoted decimal
/// string, its digits as `u64`'s `Display` writes them.
pub(crate) fn push_u64_quoted(out: &mut Vec<u8>, value: u64) {
    push_u64_quoted_element(out, value, true);
}

/// Appends `value` as the Beacon API writes a signed integer (a reward that
/// can be a penalty): a quoted decimal string, with a `-` before the digits of
/// a negative one, as `i64`'s `Display` writes it. Formatted in a stack
/// buffer, so it allocates nothing beyond `out`'s own growth.
pub(crate) fn push_i64_quoted(out: &mut Vec<u8>, value: i64) {
    let mut buffer = itoa::Buffer::new();
    let digits = buffer.format(value).as_bytes();
    out.reserve(digits.len() + 2);
    out.push(b'"');
    out.extend_from_slice(digits);
    out.push(b'"');
}

/// Appends `value` as one element of a list of quoted integers: a comma
/// unless it is the `first`, then the quoted decimal. Built whole in a stack
/// buffer and copied once, so a list of hundreds of thousands of indices (an
/// epoch's committees) costs one capacity check per element rather than one
/// per byte written.
pub(crate) fn push_u64_quoted_element(out: &mut Vec<u8>, value: u64, first: bool) {
    let mut buffer: ElementBuffer = [0; U64_DIGITS + 3];
    let end = buffer.len() - 1;
    buffer[end] = b'"';
    let mut start = write_digits(&mut buffer, end, value) - 1;
    buffer[start] = b'"';
    if !first {
        start -= 1;
        buffer[start] = b',';
    }
    out.extend_from_slice(&buffer[start..]);
}

/// Appends `values` as a JSON array of quoted decimal strings, as the Beacon
/// API writes a list of validator indices.
pub(crate) fn push_u64_quoted_array(out: &mut Vec<u8>, values: &[u64]) {
    out.push(b'[');
    if let Some((first, rest)) = values.split_first() {
        push_u64_quoted_element(out, *first, true);
        for value in rest {
            push_u64_quoted_element(out, *value, false);
        }
    }
    out.push(b']');
}

/// Appends `bytes` as a quoted, `0x`-prefixed lowercase hex string, the
/// encoding of every fixed-width byte type in the Beacon API.
pub(crate) fn push_hex_quoted(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(b"\"0x");
    let start = out.len();
    out.resize(start + bytes.len() * 2, 0);
    encode_hex_lower(bytes, &mut out[start..]);
    out.push(b'"');
}

/// Appends `true` or `false`.
pub(crate) fn push_bool(out: &mut Vec<u8>, value: bool) {
    out.extend_from_slice(if value { b"true" } else { b"false" });
}

/// Appends `name` as a JSON string, unescaped.
///
/// For the fixed names a schema here writes (a validator status). Checked in
/// debug builds: a name with a character JSON escapes would need the escape
/// this module exists to skip.
pub(crate) fn push_name_quoted(out: &mut Vec<u8>, name: &str) {
    debug_assert!(
        name.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'),
        "{name:?} is not a plain name"
    );
    out.push(b'"');
    out.extend_from_slice(name.as_bytes());
    out.push(b'"');
}

/// Appends the head of a [`Flagged`](super::Flagged) body,
/// `{"execution_optimistic":…,"finalized":…,"data":`, leaving the caller to
/// write `data` and then the closing `}`. The keys in declaration order, as
/// serde_json writes the struct.
pub(crate) fn push_flagged_head(out: &mut Vec<u8>, execution_optimistic: bool, finalized: bool) {
    out.extend_from_slice(b"{\"execution_optimistic\":");
    push_bool(out, execution_optimistic);
    out.extend_from_slice(b",\"finalized\":");
    push_bool(out, finalized);
    out.extend_from_slice(b",\"data\":");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn written(write: impl FnOnce(&mut Vec<u8>)) -> String {
        let mut out = Vec::new();
        write(&mut out);
        String::from_utf8(out).unwrap()
    }

    /// Every digit count from 1 to 20, the edges around each power of ten,
    /// and a spread of values, against `u64`'s own `Display`.
    #[test]
    fn integers_are_written_as_display_writes_them() {
        let mut values = vec![0, 1, 9, 10, 11, 99, 100, 101, 999, 1000, u64::MAX];
        let mut power = 1u64;
        while let Some(next) = power.checked_mul(10) {
            values.extend([next - 1, next, next + 1]);
            power = next;
        }
        values.extend((0..10_000u64).map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15)));
        for value in values {
            assert_eq!(
                written(|out| push_u64_quoted(out, value)),
                format!("\"{value}\"")
            );
            assert_eq!(
                written(|out| push_u64_quoted(out, value)),
                serde_json::to_string(&value.to_string()).unwrap()
            );
        }
    }

    /// Signed integers: every digit count on both sides of zero, the edges
    /// around each power of ten, and both extremes, against `i64`'s own
    /// `Display` and serde_json's encoding of that string.
    #[test]
    fn signed_integers_are_written_as_display_writes_them() {
        let mut values = vec![
            0i64,
            1,
            -1,
            9,
            -9,
            10,
            -10,
            i64::MAX,
            i64::MIN,
            i64::MIN + 1,
        ];
        let mut power = 1i64;
        while let Some(next) = power.checked_mul(10) {
            values.extend([next - 1, next, next + 1, -(next - 1), -next, -(next + 1)]);
            power = next;
        }
        values.extend((0..10_000u64).map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15) as i64));
        for value in values {
            let written = written(|out| push_i64_quoted(out, value));
            assert_eq!(written, format!("\"{value}\""));
            assert_eq!(written, serde_json::to_string(&value.to_string()).unwrap());
        }
        let mut out = b"[".to_vec();
        push_i64_quoted(&mut out, -5);
        out.push(b',');
        push_u64_quoted(&mut out, 5);
        out.push(b']');
        assert_eq!(out, br#"["-5","5"]"#, "appended after what is there");
    }

    /// List elements carry their comma and quotes exactly as serde_json
    /// writes a list of decimal strings, every digit count included.
    #[test]
    fn quoted_arrays_are_serde_jsons() {
        let mut values = vec![0, 9, 10, 99, 100, 1_234_567, u64::MAX];
        let mut power = 1u64;
        while let Some(next) = power.checked_mul(10) {
            values.extend([next - 1, next]);
            power = next;
        }
        for len in [0, 1, 2, values.len()] {
            let slice = &values[..len];
            let strings: Vec<String> = slice.iter().map(u64::to_string).collect();
            assert_eq!(
                written(|out| push_u64_quoted_array(out, slice)),
                serde_json::to_string(&strings).unwrap(),
                "{len} values"
            );
        }
        assert_eq!(
            written(|out| push_u64_quoted_element(out, 7, false)),
            ",\"7\""
        );
        assert_eq!(
            written(|out| push_u64_quoted_element(out, 7, true)),
            "\"7\""
        );
    }

    #[test]
    fn hex_is_quoted_and_prefixed() {
        for len in [0usize, 1, 20, 32, 48, 96, 129] {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 53 + 7) as u8).collect();
            assert_eq!(
                written(|out| push_hex_quoted(out, &bytes)),
                format!("\"0x{}\"", hex::encode(&bytes)),
                "{len} bytes"
            );
        }
    }

    #[test]
    fn the_flagged_head_is_serde_jsons_up_to_data() {
        #[derive(serde::Serialize)]
        struct Unit;
        for (optimistic, finalized) in [(false, false), (true, false), (false, true), (true, true)]
        {
            let mut out = Vec::new();
            push_flagged_head(&mut out, optimistic, finalized);
            out.extend_from_slice(b"null}");
            let expected = serde_json::to_vec(&super::super::Flagged {
                execution_optimistic: optimistic,
                finalized,
                data: Unit,
            })
            .unwrap();
            assert_eq!(
                String::from_utf8(out).unwrap(),
                String::from_utf8(expected).unwrap()
            );
        }
    }
}
