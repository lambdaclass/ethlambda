//! Defenses for untrusted text (peer client names, URLs, error strings) that ends
//! up in log lines.
//!
//! [`sanitize_inline`] removes everything a terminal could interpret, so a value
//! can neither recolor the screen, set the window title, nor start a forged log
//! line. [`redact_url_credentials`] masks secrets that operators often paste into
//! endpoint URLs, and tokens found anywhere in text. [`is_secret_field`] names
//! the fields whose whole value is a secret.

use std::{borrow::Cow, fmt};

use crate::taint::{
    cuts_before_assignment, escaped_blank_ends_value, past_padded_assignments,
    secret_assignment_starts,
};

/// What replaces a secret query parameter, API-key path segment or secret
/// field value.
pub const REDACTED: &str = "[REDACTED]";
/// What replaces a JSON Web Token found in text.
pub const REDACTED_JWT: &str = "[REDACTED_JWT]";

/// URL query and fragment parameters whose value is a credential, compared
/// without regard to case.
const SECRET_URL_PARAMS: &[&str] = &[
    "api_key",
    "apikey",
    "api-key",
    "key",
    "token",
    "secret",
    "auth",
    "password",
    "passwd",
    "jwt",
    "access_token",
    "refresh_token",
    "auth_token",
    "client_secret",
];

/// Path segments naming the credential in the segment after them
/// (`/token/<secret>`): that whole segment is masked, however short. Compared
/// without regard to case.
const SECRET_PATH_PREFIXES: &[&str] = &["apikey", "api-key", "token"];

/// Path segments after which RPC providers put an API key: Alchemy's
/// `/v2/<key>`, Infura's `/v3/<key>`. Versioned REST paths use them too
/// (`/v2/blocks`), so the segment after them is masked only when it is at
/// least [`MIN_PATH_API_KEY_LEN`] characters long. Compared without regard to
/// case.
const VERSIONED_PATH_PREFIXES: &[&str] = &["v2", "v3"];

/// Shortest segment taken for an API key after one of
/// [`VERSIONED_PATH_PREFIXES`]; shorter segments are path words.
const MIN_PATH_API_KEY_LEN: usize = 16;

/// Field names whose value is a secret, matched whole or as the last part of a
/// name (`db_password`, `node.private_key`, `voting_keystore_password`),
/// without regard to case. `key` and `token` alone are not secrets
/// (`storage_key`, `public_key`, `validator_pubkey`, `enr_key`), and neither
/// are paths to a secret (`jwt_secret_path`, `secrets_dir`).
const SECRET_FIELD_NAMES: &[&str] = &[
    // Engine API, keymanager and HTTP credentials.
    "jwt",
    "jwt_secret",
    "execution_jwt_secret",
    "secret",
    "authorization",
    "proxy_authorization",
    "bearer_token",
    "access_token",
    "refresh_token",
    "auth_token",
    "api_key",
    "apikey",
    "keymanager_token",
    "rpc_token",
    "client_secret",
    // Keystores and key material.
    "password",
    "passwd",
    "passphrase",
    "keystore_password",
    "voting_keystore_password",
    "mnemonic",
    "seed",
    "secret_key",
    "private_key",
    "privkey",
    "bls_secret_key",
    "xmss_secret_key",
    "signing_key",
    // Web3Signer and TLS client identities.
    "tls_private_key",
    "client_identity_password",
    "web3signer_auth",
    "web3signer_tls_key",
];

/// Most bytes [`truncate_text`] keeps from one value for a bounded copy (the
/// quarantine preview's source, a derived event id).
pub const MAX_TEXT_BYTES: usize = 4096;

/// Start of a compact JSON Web Token's header and payload: `{"` in base64url.
const JWT_PART_PREFIX: &str = "eyJ";
/// Shortest run of base64url characters each JWT part needs after its start.
const MIN_JWT_PART_LEN: usize = 8;

const ESC: char = '\x1b';
const BEL: char = '\x07';
/// C1 control-sequence introducer, the one-character form of `ESC [`.
const C1_CSI: char = '\u{9b}';
/// C1 string introducers: DCS, SOS, OSC, PM, APC.
const C1_STRING_STARTS: [char; 5] = ['\u{90}', '\u{98}', '\u{9d}', '\u{9e}', '\u{9f}'];
/// C1 string terminator, the one-character form of `ESC \`.
const C1_ST: char = '\u{9c}';

/// Whether `s` holds anything [`sanitize_inline`] would change.
fn needs_sanitizing(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.iter().enumerate().any(|(index, &byte)| {
        byte < 0x20
            || byte == 0x7f
            // C1 controls (U+0080..=U+009F) encode as 0xC2 0x80..=0x9F in UTF-8.
            || (byte == 0xc2 && bytes.get(index + 1).is_some_and(|next| (0x80..=0x9f).contains(next)))
    })
}

fn is_control(c: char) -> bool {
    matches!(c, '\0'..='\x1f' | '\x7f' | '\u{80}'..='\u{9f}')
}

/// Writes `s` to `out` with terminal escape sequences (CSI, OSC and the other
/// string sequences, in their ESC and C1 forms) removed, other C0/DEL/C1 control
/// characters dropped, and each run of `\r`, `\n` and `\t` collapsed to one space.
pub fn sanitize_inline<W: fmt::Write + ?Sized>(s: &str, out: &mut W) -> fmt::Result {
    if !needs_sanitizing(s) {
        return out.write_str(s);
    }

    let mut chars = s.chars().peekable();
    let mut pending_space = false;
    while let Some(c) = chars.next() {
        match c {
            '\r' | '\n' | '\t' => pending_space = true,
            ESC => match chars.next() {
                // CSI: parameters and intermediates, then one final byte in 0x40..=0x7e.
                Some('[') => skip_csi(&mut chars),
                // OSC, DCS, SOS, PM, APC: a string ended by BEL or ST.
                Some(']' | 'P' | 'X' | '^' | '_') => skip_string(&mut chars),
                // Two-character escapes (`ESC c`, `ESC 7`, ...): drop both.
                Some(_) | None => {}
            },
            C1_CSI => skip_csi(&mut chars),
            c if C1_STRING_STARTS.contains(&c) => skip_string(&mut chars),
            c if is_control(c) => {}
            c => {
                if pending_space {
                    out.write_char(' ')?;
                    pending_space = false;
                }
                out.write_char(c)?;
            }
        }
    }
    if pending_space {
        out.write_char(' ')?;
    }
    Ok(())
}

fn skip_csi(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    for c in chars.by_ref() {
        if ('\x40'..='\x7e').contains(&c) {
            return;
        }
    }
}

fn skip_string(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(c) = chars.next() {
        match c {
            BEL | C1_ST => return,
            ESC if chars.peek() == Some(&'\\') => {
                chars.next();
                return;
            }
            _ => {}
        }
    }
}

/// Owned version of [`sanitize_inline`].
pub fn sanitize(s: &str) -> Cow<'_, str> {
    if !needs_sanitizing(s) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    // Writing to a String never fails.
    let _ = sanitize_inline(s, &mut out);
    Cow::Owned(out)
}

/// Masks credentials:
///
/// - the user part of a URL, with or without a password
///   (`scheme://user:pass@host`, `scheme://token@host`), becomes `***`. The one
///   exception is `enode://<id>@host` without a password: its user part is the
///   peer's node id, not a secret;
/// - the value of a secret URL query or fragment parameter (`?api_key=...`,
///   `&token=...`, see [`SECRET_URL_PARAMS`]) becomes [`REDACTED`];
/// - the URL path segment after `apikey`, `api-key` or `token` becomes
///   [`REDACTED`], whatever its length or characters; the one after `v2` or
///   `v3` (an RPC provider's API key: `/v2/<key>`, `/v3/<key>`) does when it
///   is at least 16 characters long, so short path words (`/v2/blocks`) stay.
///   A segment ends at `/`, `?` or `#`, or where the URL ends (at a quote, an
///   angle bracket or a blank); when the URL ends in its path, the `)`, `]`,
///   `}`, `,` and `;` that end its last segment close the text around it and
///   stay after the mask;
/// - the token after `Bearer` and its spaces or tabs becomes `***`, up to
///   where an assignment to a secret field with a value starts
///   (`Bearer abc\tjwt_secret=x`, see [`bearer_token_end`]). One that starts
///   right after the blanks (`Bearer jwt_secret="x"`) is no token and stays
///   whole, for
///   [`redact_secret_assignments`](crate::taint::redact_secret_assignments)
///   to mask its value: text this function alone cleans keeps it, so every
///   caller that writes text out runs both
///   ([`redact_credentials`](crate::taint::redact_credentials)). A token
///   whose trailing `=` padding only makes it look like an empty one
///   (`Bearer x-secret=`, `Bearer x-secret==`) is masked whole, and so is the
///   value after it when blanks and one follow (`Bearer x-secret= ok`), or a
///   quoted one right after it (`Bearer x-secret=" ok"`), but never a quote
///   that closes the string around the token (`"Bearer x-secret="`; see
///   [`past_padded_assignments`]);
/// - a compact JSON Web Token anywhere in the text (`eyJ...` header and
///   payload, then a signature) becomes [`REDACTED_JWT`].
///
/// Text without credentials is borrowed back.
pub fn redact_url_credentials(s: &str) -> Cow<'_, str> {
    let redacted = redact_urls_and_bearer_tokens(s);
    if let Cow::Owned(without_jwts) = redact_jwts(&redacted) {
        return Cow::Owned(without_jwts);
    }
    redacted
}

/// [`redact_url_credentials`] but for JSON Web Tokens.
///
/// One pass, linear in the length of `s`: the next `://` and the next bearer
/// token are searched for again only once the cursor has passed the ones found
/// before (never once a search found none), and a URL's end only up to the
/// next `://`, so no byte is scanned again for every URL or token before it.
fn redact_urls_and_bearer_tokens(s: &str) -> Cow<'_, str> {
    // Byte offsets in `s` of the first `://` and the first bearer token at or
    // after some earlier cursor; `None` when there is none.
    let mut next_url = s.find("://");
    let mut next_bearer = find_bearer(s, 0);
    if next_url.is_none() && next_bearer.is_none() {
        return Cow::Borrowed(s);
    }

    let mut out = String::with_capacity(s.len());
    let mut changed = false;
    let mut pos = 0;
    while pos < s.len() {
        next_url = next_url_from(s, pos, next_url);
        next_bearer = next_bearer_from(s, pos, next_bearer);
        match (next_url, next_bearer) {
            (Some(url), bearer) if bearer.is_none_or(|(bearer, _)| url < bearer) => {
                let authority_start = url + 3;
                out.push_str(&s[pos..authority_start]);
                let authority_end = s[authority_start..]
                    .find(|c: char| matches!(c, '/' | '?' | '#') || c.is_whitespace() || c == '"')
                    .map_or(s.len(), |len| authority_start + len);
                let authority = &s[authority_start..authority_end];
                match authority.rfind('@') {
                    // `enode://<node id>@host:port` names a peer and must stay readable.
                    Some(at)
                        if url_scheme(&s[pos..url]).eq_ignore_ascii_case("enode")
                            && !authority[..at].contains(':') =>
                    {
                        out.push_str(authority)
                    }
                    Some(at) => {
                        out.push_str("***");
                        out.push_str(&authority[at..]);
                        changed = true;
                    }
                    None => out.push_str(authority),
                }
                pos = authority_end;
                // The URL's path, query and fragment, up to where the URL ends
                // or the next URL's scheme starts (that URL is the next round's).
                // The next `://` counts from the authority's end, so one that the
                // authority ends inside of is no URL; the URL's end is searched
                // for only before it.
                next_url = next_url_from(s, pos, next_url);
                let tail_end = match next_url {
                    Some(next) => s[pos..next]
                        .find(ends_url)
                        .map_or(next - url_scheme(&s[pos..next]).len(), |len| pos + len),
                    None => s[pos..].find(ends_url).map_or(s.len(), |len| pos + len),
                };
                changed |= push_url_tail(&mut out, &s[pos..tail_end]);
                pos = tail_end;
            }
            (_, Some((_, token_start))) => {
                out.push_str(&s[pos..token_start]);
                // `Bearer jwt_secret="x"` holds no token but an assignment to
                // a secret field, left whole for the secret-assignment pass:
                // masked here, its name would go and its quoted value stay.
                // A padded token that ends like one (`Bearer x-secret= ok`)
                // goes with the value after it, whichever is the secret.
                let token_end = if secret_assignment_starts(s, token_start) {
                    token_start
                } else {
                    let end = bearer_token_end(s, token_start);
                    past_padded_assignments(s, token_start, end, bearer_token_end)
                };
                if token_end > token_start {
                    out.push_str("***");
                    changed = true;
                }
                pos = token_end;
            }
            (_, None) => {
                out.push_str(&s[pos..]);
                pos = s.len();
            }
        }
    }

    if changed {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(s)
    }
}

/// Where the bearer token starting at `start` ends: at a blank or line break,
/// a quote (at its backslash when it is written escaped, `\"`, as the
/// secret-assignment pass ends an unquoted value), `,` or `;`; at any other
/// character that cannot be part of a field name (`&`, `|`, `/`, `:`, a run of
/// backslashes, ...) that an assignment to a secret field starts right after
/// ([`cuts_before_assignment`]), as in `Bearer abc|jwt_secret="x"`; or at a blank or line break written escaped
/// (`\t`, as `{:?}` and serde's messages write a tab) that one follows
/// ([`escaped_blank_ends_value`]), as in `Bearer abc\tjwt_secret="x"`. Those
/// are where the secret-assignment pass reads such an assignment's name from,
/// so the assignment is masked on its own rather than its name with the
/// token. Any other such character or escape stays in the token. A letter
/// counts as escaped after an odd run of backslashes, each run counted once
/// going forward; the result is a character boundary.
fn bearer_token_end(s: &str, start: usize) -> usize {
    let bytes = s.as_bytes();
    let mut end = start;
    while let Some(c) = s[end..].chars().next() {
        if c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';') {
            return end;
        }
        if c == '\\' {
            let run_start = end;
            while bytes.get(end) == Some(&b'\\') {
                end += 1;
            }
            let escapes_quote = matches!(bytes.get(end), Some(b'"' | b'\''));
            if (end - run_start) % 2 == 1 && (escapes_quote || escaped_blank_ends_value(s, end)) {
                return end - 1;
            }
            if cuts_before_assignment(s, end - 1, end) {
                return run_start;
            }
            continue;
        }
        let next = end + c.len_utf8();
        if cuts_before_assignment(s, end, next) {
            return end;
        }
        end = next;
    }
    end
}

/// Where a URL in text ends: blanks, quotes, angle brackets and backticks.
fn ends_url(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`')
}

/// Writes a URL's path, query and fragment with API keys in the path and
/// secret parameter values masked. Returns whether anything was masked.
fn push_url_tail(out: &mut String, tail: &str) -> bool {
    let (before_fragment, fragment) = tail.split_at(tail.find('#').unwrap_or(tail.len()));
    let (path, query) =
        before_fragment.split_at(before_fragment.find('?').unwrap_or(before_fragment.len()));
    let mut changed = push_url_path(out, path, query.is_empty() && fragment.is_empty());
    if let Some(query) = query.strip_prefix('?') {
        out.push('?');
        changed |= push_url_params(out, query);
    }
    if let Some(fragment) = fragment.strip_prefix('#') {
        out.push('#');
        changed |= push_url_params(out, fragment);
    }
    changed
}

/// Writes a URL path with the segment after a secret prefix
/// ([`SECRET_PATH_PREFIXES`]) masked whole, and the one after a versioned
/// prefix ([`VERSIONED_PATH_PREFIXES`]) masked whole when it is at least
/// [`MIN_PATH_API_KEY_LEN`] characters long. A segment is everything between
/// two `/`, punctuation included, except at the end of a URL that ends in its
/// path (`ends_url`): there the characters that close the text around the URL
/// ([`closes_text_around_url`]) end the last segment and stay after the mask.
fn push_url_path(out: &mut String, path: &str, ends_url: bool) -> bool {
    let mut changed = false;
    let mut previous = "";
    let last = path.split('/').count() - 1;
    for (index, segment) in path.split('/').enumerate() {
        if index > 0 {
            out.push('/');
        }
        let key = if ends_url && index == last {
            segment.trim_end_matches(closes_text_around_url)
        } else {
            segment
        };
        // A segment is compared as the server reads it, percent-decoded:
        // `/%74oken/<secret>` names the same credential as `/token/<secret>`.
        let previous_name = percent_decoded(previous);
        let after = |prefixes: &[&str]| {
            prefixes
                .iter()
                .any(|prefix| previous_name.eq_ignore_ascii_case(prefix))
        };
        // A mask an earlier pass wrote stays as it is, its own closing
        // bracket no closing character of the text around.
        let already_masked = segment
            .strip_prefix(REDACTED)
            .is_some_and(|rest| rest.chars().all(closes_text_around_url));
        let masked = !key.is_empty()
            && !already_masked
            && (after(SECRET_PATH_PREFIXES)
                || (after(VERSIONED_PATH_PREFIXES) && key.chars().count() >= MIN_PATH_API_KEY_LEN));
        if masked {
            out.push_str(REDACTED);
            // The closing characters trimmed off the key, if any.
            out.push_str(&segment[key.len()..]);
            changed = true;
        } else {
            out.push_str(segment);
        }
        previous = segment;
    }
    changed
}

/// A character that closes the text around a URL (`(https://h/x)`,
/// `https://h/x, next`) when it ends a URL that ends in its path. Inside a
/// path segment, or before `/`, `?` or `#`, it is part of the URL.
fn closes_text_around_url(c: char) -> bool {
    matches!(c, ')' | ']' | '}' | ',' | ';')
}

/// Writes `name=value` pairs joined by `&`, with the value of every secret
/// parameter ([`SECRET_URL_PARAMS`]) masked.
fn push_url_params(out: &mut String, params: &str) -> bool {
    let mut changed = false;
    for (index, pair) in params.split('&').enumerate() {
        if index > 0 {
            out.push('&');
        }
        match pair.split_once('=') {
            // The name as the server reads it, percent-decoded: `%61pi_key`
            // and `api%5Fkey` are `api_key`.
            Some((name, value))
                if !value.is_empty()
                    && SECRET_URL_PARAMS
                        .iter()
                        .any(|secret| percent_decoded(name).eq_ignore_ascii_case(secret)) =>
            {
                out.push_str(name);
                out.push('=');
                out.push_str(REDACTED);
                changed = true;
            }
            _ => out.push_str(pair),
        }
    }
    changed
}

/// `text` with every `%XX` escape (two hex digits, any case) decoded, in one
/// pass; anything else, a `%` without two hex digits after it included, is
/// kept as it is. Bytes that do not form UTF-8 are replaced, which keeps a
/// name compared against ASCII ones from matching by accident.
fn percent_decoded(text: &str) -> Cow<'_, str> {
    if !text.contains('%') {
        return Cow::Borrowed(text);
    }
    let bytes = text.as_bytes();
    let hex = |byte: u8| (byte as char).to_digit(16).map(|digit| digit as u8);
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%'
            && let (Some(high), Some(low)) = (
                bytes.get(at + 1).copied().and_then(hex),
                bytes.get(at + 2).copied().and_then(hex),
            )
        {
            decoded.push(high << 4 | low);
            at += 3;
        } else {
            decoded.push(bytes[at]);
            at += 1;
        }
    }
    Cow::Owned(String::from_utf8_lossy(&decoded).into_owned())
}

/// Replaces every compact JSON Web Token in `s` with [`REDACTED_JWT`]: `eyJ`
/// and at least 8 base64url characters, a dot, the same again, a dot and at
/// least 8 base64url characters.
///
/// One pass, linear in the length of `s`: a token lies inside one maximal run
/// of base64url characters and dots, as three consecutive dot-separated
/// segments of it. Each run is split at its dots once, and each segment is
/// tried at most once as a header, with the two after it as payload and
/// signature, so no byte is scanned again for every `eyJ` before it.
fn redact_jwts(s: &str) -> Cow<'_, str> {
    if !s.contains(JWT_PART_PREFIX) {
        return Cow::Borrowed(s);
    }
    let bytes = s.as_bytes();
    let mut out = String::new();
    let mut copied = 0;
    // The current run's segments, as byte ranges.
    let mut segments: Vec<(usize, usize)> = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if !is_jwt_byte(bytes[at]) {
            at += 1;
            continue;
        }
        segments.clear();
        let mut segment_start = at;
        while at < bytes.len() && is_jwt_byte(bytes[at]) {
            if bytes[at] == b'.' {
                segments.push((segment_start, at));
                segment_start = at + 1;
            }
            at += 1;
        }
        segments.push((segment_start, at));

        let mut first = 0;
        while let Some(&[header, payload, signature]) = segments.get(first..first + 3) {
            match jwt_start(s, header, payload, signature) {
                Some(token_start) => {
                    // Runs are ASCII and bounded by ASCII bytes or the ends of
                    // `s`, so every offset here is a character boundary.
                    out.push_str(&s[copied..token_start]);
                    out.push_str(REDACTED_JWT);
                    copied = signature.1;
                    first += 3;
                }
                None => first += 1,
            }
        }
    }
    if copied == 0 {
        return Cow::Borrowed(s);
    }
    out.push_str(&s[copied..]);
    Cow::Owned(out)
}

/// Where the JSON Web Token made of three consecutive segments of a run
/// starts, if they make one: the header runs from the first `eyJ` in its
/// segment to the segment's end, the payload segment starts with `eyJ`, each
/// has at least [`MIN_JWT_PART_LEN`] characters after `eyJ`, and the
/// signature segment has at least [`MIN_JWT_PART_LEN`]. The first `eyJ` gives
/// the longest header, so no later one can match where it does not.
fn jwt_start(
    s: &str,
    header: (usize, usize),
    payload: (usize, usize),
    signature: (usize, usize),
) -> Option<usize> {
    let part_len = JWT_PART_PREFIX.len() + MIN_JWT_PART_LEN;
    let header_start = header.0 + s[header.0..header.1].find(JWT_PART_PREFIX)?;
    let is_token = header.1 - header_start >= part_len
        && s[payload.0..payload.1].starts_with(JWT_PART_PREFIX)
        && payload.1 - payload.0 >= part_len
        && signature.1 - signature.0 >= MIN_JWT_PART_LEN;
    is_token.then_some(header_start)
}

/// A byte a compact JSON Web Token is made of: base64url (`[A-Za-z0-9_-]`)
/// or the dot between its parts.
fn is_jwt_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

/// An endpoint URL as it may be logged: the scheme, host and port, and the
/// path with credential segments masked ([`redact_url_credentials`]'s path
/// rules). The user part (`user:pass@`), the query and the fragment are
/// dropped whole, since a provider can put a key in any of them under any
/// name. Credentials and secret assignments in what is left
/// (`https://host/x;password=...`), and in text without a `://`, which is
/// treated as free text, are masked by
/// [`redact_credentials`](crate::taint::redact_credentials). Escapes and
/// controls are stripped.
///
/// Only for what a log line shows: requests keep using the URL itself.
pub fn redact_endpoint_url(url: &str) -> String {
    let url = url.trim();
    let Some(scheme_end) = url.find("://") else {
        return sanitize(&crate::taint::redact_credentials(url)).into_owned();
    };
    let authority_start = scheme_end + 3;
    let rest = &url[authority_start..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    // The last `@` ends the user part: `user:p@ss@host` keeps only `host`.
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let after_authority = &rest[authority_end..];
    let path_end = after_authority
        .find(['?', '#'])
        .unwrap_or(after_authority.len());
    let path = &after_authority[..path_end];

    let mut out = String::with_capacity(authority_start + host.len() + path.len());
    out.push_str(&url[..authority_start]);
    out.push_str(host);
    push_url_path(&mut out, path, false);
    // What the host, the path or text around the URL may still hold: a JWT, a
    // bearer token, an assignment to a secret field (`/x;password=alpha`).
    sanitize(&crate::taint::redact_credentials(&out)).into_owned()
}

/// `text` cut to at most `max_bytes` bytes at a character boundary, ending in
/// `...` when anything was cut.
pub fn truncate_text(text: &str, max_bytes: usize) -> String {
    const MARKER: &str = "...";
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes.saturating_sub(MARKER.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut cut = String::with_capacity(end + MARKER.len());
    cut.push_str(&text[..end]);
    cut.push_str(MARKER);
    cut
}

/// Untrusted text as a bounded copy keeps it: credentials redacted, escapes
/// and controls stripped, then cut to [`MAX_TEXT_BYTES`]. Cleaning comes first,
/// so a cut never leaves half a credential unredacted.
pub fn clean_bounded(text: &str) -> String {
    truncate_text(
        &sanitize(&crate::taint::redact_credentials(text)),
        MAX_TEXT_BYTES,
    )
}

/// Whether the field `name` holds a secret, so its value must never be
/// written: one of [`SECRET_FIELD_NAMES`], whole or after a `_`, `.` or `-`
/// (`db_password`, `node.private_key`), without regard to case. `public_key`,
/// `pubkey`, `storage_key` and the like are not secrets.
pub fn is_secret_field(name: &str) -> bool {
    SECRET_FIELD_NAMES.iter().any(|secret| {
        let Some(split) = name.len().checked_sub(secret.len()) else {
            return false;
        };
        name.is_char_boundary(split)
            && name[split..].eq_ignore_ascii_case(secret)
            && (split == 0 || matches!(name.as_bytes()[split - 1], b'_' | b'.' | b'-'))
    })
}

/// The URL scheme that ends where `before` ends: its trailing run of
/// `[A-Za-z0-9+.-]`.
fn url_scheme(before: &str) -> &str {
    let start = before
        .bytes()
        .rposition(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')))
        // The byte found is not ASCII or not a scheme character; everything after
        // it is ASCII, so `index + 1` is a character boundary.
        .map_or(0, |index| index + 1);
    &before[start..]
}

/// The first `://` in `s` at or after `from`, given `found`, the first one at or
/// after an earlier offset (`None` when there was none, so there is none after
/// `from` either). Searches again only when `found` lies before `from`.
fn next_url_from(s: &str, from: usize, found: Option<usize>) -> Option<usize> {
    match found {
        Some(url) if url < from => s[from..].find("://").map(|url| from + url),
        found => found,
    }
}

/// [`next_url_from`] for [`find_bearer`]'s matches.
fn next_bearer_from(s: &str, from: usize, found: Option<(usize, usize)>) -> Option<(usize, usize)> {
    match found {
        Some((bearer, _)) if bearer < from => find_bearer(s, from),
        found => found,
    }
}

/// Finds, at or after byte offset `from`, a case-insensitive `bearer` that
/// starts a word and is followed by one or more ASCII spaces or tabs. Returns
/// the byte offsets in `s` of the word and of the token after all of those
/// spaces and tabs.
fn find_bearer(s: &str, from: usize) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let needle = b"bearer";
    (from..bytes.len().saturating_sub(needle.len())).find_map(|start| {
        let word_end = start + needle.len();
        let is_bearer = bytes[start..word_end].eq_ignore_ascii_case(needle)
            && (start == 0 || !bytes[start - 1].is_ascii_alphanumeric())
            && matches!(bytes[word_end], b' ' | b'\t');
        if !is_bearer {
            return None;
        }
        let blanks = bytes[word_end..]
            .iter()
            .take_while(|byte| matches!(byte, b' ' | b'\t'))
            .count();
        Some((start, word_end + blanks))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean(s: &str) -> String {
        sanitize(s).into_owned()
    }

    #[test]
    fn plain_text_is_borrowed_unchanged() {
        assert!(matches!(
            sanitize("Lighthouse/v8.0.0-stable"),
            Cow::Borrowed(_)
        ));
        assert!(matches!(sanitize("héllo ✓ │"), Cow::Borrowed(_)));
    }

    #[test]
    fn csi_sequences_are_removed() {
        assert_eq!(clean("\x1b[31mred\x1b[0m text"), "red text");
        assert_eq!(clean("\x1b[2J\x1b[Hcleared"), "cleared");
        assert_eq!(clean("\u{9b}31mc1 csi"), "c1 csi");
    }

    #[test]
    fn osc_sequences_are_removed() {
        assert_eq!(clean("\x1b]0;pwned\x07title"), "title");
        assert_eq!(
            clean("\x1b]8;;https://evil.example\x1b\\link\x1b]8;;\x1b\\"),
            "link"
        );
        assert_eq!(clean("\u{9d}0;pwned\u{9c}after"), "after");
        assert_eq!(clean("\x1bPdcs payload\x1b\\done"), "done");
    }

    #[test]
    fn newlines_cannot_forge_log_lines() {
        let forged = "peer said hi\n2026-12-10T00:00:00.000Z ERROR [chain] fake";
        let cleaned = clean(forged);
        assert!(!cleaned.contains('\n'));
        assert_eq!(
            cleaned,
            "peer said hi 2026-12-10T00:00:00.000Z ERROR [chain] fake"
        );
        assert_eq!(clean("a\r\n\tb"), "a b");
        assert_eq!(clean("trailing\n"), "trailing ");
    }

    #[test]
    fn other_controls_are_dropped() {
        assert_eq!(clean("a\0b\x07c\x7fd\u{85}e\x1bcf"), "abcdef");
        assert_eq!(clean("lone escape at end\x1b"), "lone escape at end");
        assert_eq!(clean("unterminated \x1b[31"), "unterminated ");
    }

    #[test]
    fn url_credentials_are_masked() {
        assert_eq!(
            redact_url_credentials("https://user:secret@rpc.example.com/v1?x=1"),
            "https://***@rpc.example.com/v1?x=1"
        );
        assert_eq!(
            redact_url_credentials("ws://u:p@host:8546 and http://a:b@c/d"),
            "ws://***@host:8546 and http://***@c/d"
        );
        assert!(matches!(
            redact_url_credentials("http://localhost:8545"),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            redact_url_credentials("no urls here"),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn node_ids_in_enode_urls_are_kept() {
        let node_id = "ab".repeat(64);
        let enode = format!("enode://{node_id}@10.0.0.1:30303?discport=30304");
        assert!(matches!(redact_url_credentials(&enode), Cow::Borrowed(_)));
        let upper = format!("peer ENODE://{node_id}@10.0.0.1:30303");
        assert!(matches!(redact_url_credentials(&upper), Cow::Borrowed(_)));
        assert_eq!(
            redact_url_credentials("enode://user:secret@10.0.0.1:30303"),
            "enode://***@10.0.0.1:30303"
        );
    }

    #[test]
    fn bare_tokens_in_other_urls_are_masked() {
        assert_eq!(
            redact_url_credentials("https://token@rpc.example.com"),
            "https://***@rpc.example.com"
        );
        assert_eq!(
            redact_url_credentials("wss://abc123@ws.example.com/v2 and postgres://user@db:5432/x"),
            "wss://***@ws.example.com/v2 and postgres://***@db:5432/x"
        );
        // Only the exact `enode` scheme is exempt.
        assert_eq!(
            redact_url_credentials("xenode://id@host"),
            "xenode://***@host"
        );
        assert_eq!(
            redact_url_credentials("(http://token@host)"),
            "(http://***@host)"
        );
    }

    #[test]
    fn bearer_tokens_are_masked() {
        assert_eq!(
            redact_url_credentials("Authorization: Bearer eyJhbGciOi.payload.sig"),
            "Authorization: Bearer ***"
        );
        assert_eq!(
            redact_url_credentials("header=\"bearer abc123\", next"),
            "header=\"bearer ***\", next"
        );
        assert!(matches!(
            redact_url_credentials("unbearer text"),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn bearer_tokens_after_several_spaces_or_tabs_are_masked() {
        assert_eq!(
            redact_url_credentials("Authorization: Bearer   secret123"),
            "Authorization: Bearer   ***"
        );
        assert_eq!(
            redact_url_credentials("Authorization: Bearer\tsecret123"),
            "Authorization: Bearer\t***"
        );
        assert_eq!(
            redact_url_credentials("BEARER \t \tsecret123, next bearer\t\tother"),
            "BEARER \t \t***, next bearer\t\t***"
        );
        // Blanks with no token after them, and a bare word, are left alone.
        assert!(matches!(
            redact_url_credentials("Authorization: Bearer   "),
            Cow::Borrowed(_)
        ));
        assert!(matches!(redact_url_credentials("bearer"), Cow::Borrowed(_)));
        assert!(matches!(
            redact_url_credentials("bearers secret123"),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn a_bearer_token_leaves_an_assignment_to_a_secret_field_whole() {
        // Tokens go whole: `=` padding, a name that is no secret field's
        // before a `=`, and any character outside a name, or escape, that no
        // such assignment follows.
        for token in [
            "my-token-123==",
            "secret_token_123",
            "abc=def",
            "eyJhbGciOi.payload.sig",
            "token1",
            "abc&def}ghi]jkl|mno/pqr+stu:vwxéyz",
            r"token1\tother",
            r"token1\\tother",
        ] {
            assert_eq!(
                redact_url_credentials(&format!("Authorization: Bearer {token}")),
                "Authorization: Bearer ***",
                "{token}"
            );
        }
        // An assignment to a secret field where the token would start is no
        // token: it stays whole, its name included.
        for text in [
            r#"Authorization: Bearer jwt_secret="alpha" ok"#,
            r#"Authorization: Bearer jwt_secret=\"alpha\" ok"#,
            "Authorization: Bearer \t jwt_secret=\"alpha\" ok",
            r#"Bearer "jwt_secret":"alpha" ok"#,
            r#"Bearer \"jwt_secret\":\"alpha\" ok"#,
            "Bearer api_key = 'alpha' ok",
        ] {
            assert!(
                matches!(redact_url_credentials(text), Cow::Borrowed(_)),
                "{text}"
            );
        }
        // A token ends where such an assignment starts after it.
        for (text, expected) in [
            (
                r#"Bearer token1\tjwt_secret=\"alpha\" ok"#,
                r#"Bearer ***\tjwt_secret=\"alpha\" ok"#,
            ),
            (
                r"Bearer token1\npassword=alpha ok",
                r"Bearer ***\npassword=alpha ok",
            ),
            (
                r#"Bearer token1&jwt_secret="alpha" ok"#,
                r#"Bearer ***&jwt_secret="alpha" ok"#,
            ),
            (
                r#"Bearer token1]\"api_key\":\"alpha\" ok"#,
                r#"Bearer ***]\"api_key\":\"alpha\" ok"#,
            ),
            (
                r#"Bearer token1|jwt_secret="alpha" ok"#,
                r#"Bearer ***|jwt_secret="alpha" ok"#,
            ),
            (
                "Bearer token1/password=alpha ok",
                "Bearer ***/password=alpha ok",
            ),
            (
                r"Bearer token1\jwt_secret = alpha ok",
                r"Bearer ***\jwt_secret = alpha ok",
            ),
            // An even run of backslashes escapes nothing: the run goes uncut.
            (
                r"Bearer token1\\tjwt_secret=alpha ok",
                r"Bearer ***\\tjwt_secret=alpha ok",
            ),
            (
                "Bearer token1ésecret:alpha ok",
                "Bearer ***ésecret:alpha ok",
            ),
        ] {
            assert_eq!(redact_url_credentials(text), expected, "{text}");
        }
        // Both passes together mask the token and the value, and leave what
        // they wrote as it is when run again, as a quarantine preview is.
        for (text, expected) in [
            (
                r#"Authorization: Bearer jwt_secret="alpha" ok"#,
                r#"Authorization: Bearer jwt_secret="[REDACTED]" ok"#,
            ),
            (
                r#"Authorization: Bearer jwt_secret=\"alpha\" ok"#,
                r#"Authorization: Bearer jwt_secret=\"[REDACTED]\" ok"#,
            ),
            (
                r#"Authorization: Bearer token1\tjwt_secret=\"alpha\" ok"#,
                r#"Authorization: Bearer ***\tjwt_secret=\"[REDACTED]\" ok"#,
            ),
            (
                "Authorization: Bearer my-token-123==",
                "Authorization: Bearer ***",
            ),
        ] {
            let redacted = crate::taint::redact_credentials(text);
            assert_eq!(redacted, expected, "{text}");
            assert_eq!(crate::taint::redact_credentials(&redacted), expected);
        }
    }

    #[test]
    fn a_padded_bearer_token_is_masked_whole() {
        // An `=` right after a secret field's name with no value right after
        // it is a token's padding (RFC 6750 `b64token`): the token goes
        // whole, and so do a value after its blanks and a quoted one right
        // after it, but not a quote that closes the string the text sits in.
        for (text, expected) in [
            (
                "Authorization: Bearer alpha-secret=",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer alpha-secret==",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer x-secret= ok",
                "Authorization: Bearer ***",
            ),
            ("Bearer alpha-secret=", "Bearer ***"),
            ("Bearer alpha-secret=, ok", "Bearer ***, ok"),
            ("Bearer x|alpha-secret=", "Bearer ***"),
            ("Bearer token1/password= alpha ok", "Bearer *** ok"),
            (
                r#""Authorization: Bearer alpha-secret=""#,
                r#""Authorization: Bearer ***""#,
            ),
            (
                r#"{"Authorization":"Bearer x-secret=","password":"alpha"}"#,
                r#"{"Authorization":"Bearer ***","password":"alpha"}"#,
            ),
            (r#"Bearer jwt_secret=" alpha" ok"#, "Bearer *** ok"),
            (r#"Bearer jwt_secret=\" alpha\" ok"#, "Bearer *** ok"),
            (r#"Bearer jwt_secret: " alpha" ok"#, "Bearer *** ok"),
        ] {
            assert_eq!(redact_url_credentials(text), expected, "{text}");
        }
        // A value right after the `=`, or a quote with one after it: an
        // assignment, left whole for the secret-assignment pass.
        for text in [
            "Authorization: Bearer jwt_secret=alpha",
            r#"Authorization: Bearer jwt_secret="alpha""#,
            r#"Authorization: Bearer jwt_secret="alpha"#,
        ] {
            assert!(
                matches!(redact_url_credentials(text), Cow::Borrowed(_)),
                "{text}"
            );
        }
        // Both passes together: the token and every value masked, the name
        // of an assignment kept, and what they wrote left as it is.
        for (text, expected) in [
            (
                "Authorization: Bearer jwt_secret=alpha",
                "Authorization: Bearer jwt_secret=[REDACTED]",
            ),
            (
                r#"Authorization: Bearer jwt_secret="alpha""#,
                r#"Authorization: Bearer jwt_secret="[REDACTED]""#,
            ),
            (
                r#"Authorization: Bearer token1|jwt_secret="alpha" ok"#,
                r#"Authorization: Bearer ***|jwt_secret="[REDACTED]" ok"#,
            ),
            (
                r#"Authorization: Bearer token1/jwt_secret="alpha" ok"#,
                r#"Authorization: Bearer ***/jwt_secret="[REDACTED]" ok"#,
            ),
            (
                "Authorization: Bearer alpha-secret=",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer x-secret= alpha ok",
                "Authorization: Bearer *** ok",
            ),
        ] {
            let redacted = crate::taint::redact_credentials(text);
            assert_eq!(redacted, expected, "{text}");
            assert_eq!(crate::taint::redact_credentials(&redacted), expected);
        }
    }

    /// A bearer token's scan asks about an assignment once after each
    /// character outside a name, each time about a distinct name, and takes
    /// in its padding's values going forward only.
    #[test]
    fn bearer_token_cuts_and_padding_take_linear_time_on_hostile_input() {
        let started = std::time::Instant::now();
        let bars = format!("Authorization: Bearer {}", "x|".repeat(500_000));
        assert_eq!(redact_url_credentials(&bars), "Authorization: Bearer ***");
        let names = format!("Bearer {}", "x|secret".repeat(200_000));
        assert_eq!(redact_url_credentials(&names), "Bearer ***");
        for candidate in ["x|secret=", "x|secret=\"", "x|secret=\\\"", "x|secret: \""] {
            let tail = candidate.repeat(200_000);
            assert_eq!(
                redact_url_credentials(&format!("Bearer {tail}")),
                format!("Bearer ***{}", &tail[1..]),
                "{candidate}"
            );
        }
        let padded = format!("Bearer {}", "x-secret= ".repeat(200_000));
        assert_eq!(redact_url_credentials(&padded), "Bearer *** ");
        // A quote right after the padding takes in what it quotes, and so
        // does the next one, right after padding too; the last one ends the
        // text.
        let tail = "x-secret=\" ".repeat(200_000);
        assert_eq!(
            redact_url_credentials(&format!("Bearer {tail}")),
            "Bearer ***\" "
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn secret_query_and_fragment_parameters_are_masked() {
        assert_eq!(
            redact_url_credentials(
                "https://rpc.example/v1?api_key=abc123&x=1&Token=t0k&apikey=a#access_token=zz&state=s"
            ),
            "https://rpc.example/v1?api_key=[REDACTED]&x=1&Token=[REDACTED]&apikey=[REDACTED]#access_token=[REDACTED]&state=s"
        );
        for name in [
            "key",
            "secret",
            "auth",
            "password",
            "passwd",
            "jwt",
            "client_secret",
        ] {
            assert_eq!(
                redact_url_credentials(&format!("wss://host/ws?{name}=hunter2 next")),
                format!("wss://host/ws?{name}=[REDACTED] next"),
                "{name}"
            );
        }
        // A `?` inside a value does not end it.
        assert_eq!(
            redact_url_credentials("http://h/?token=abc?def&b=2"),
            "http://h/?token=[REDACTED]&b=2"
        );
        // Other parameters, and empty values, stay.
        for kept in [
            "http://localhost:8545/?x=1&keys=2",
            "enode://abcd@10.0.0.1:30303?discport=30304",
            "http://h/?token=",
        ] {
            assert!(
                matches!(redact_url_credentials(kept), Cow::Borrowed(_)),
                "{kept}"
            );
        }
    }

    #[test]
    fn provider_api_keys_in_url_paths_are_masked() {
        assert_eq!(
            redact_url_credentials(
                "endpoint https://eth-mainnet.g.alchemy.com/v2/abcdEFGH1234ijklMNOP5678 failed"
            ),
            "endpoint https://eth-mainnet.g.alchemy.com/v2/[REDACTED] failed"
        );
        assert_eq!(
            redact_url_credentials("https://mainnet.infura.io/v3/0123456789abcdef0123456789abcdef"),
            "https://mainnet.infura.io/v3/[REDACTED]"
        );
        assert_eq!(
            redact_url_credentials("wss://x.example/ApiKey/ab_cd-ef0123456789xyz/ws"),
            "wss://x.example/ApiKey/[REDACTED]/ws"
        );
        // Punctuation that closes a sentence stays after the mask.
        assert_eq!(
            redact_url_credentials("(see https://h/v2/abcdefghijklmnopqrst), next"),
            "(see https://h/v2/[REDACTED]), next"
        );
        // A mask already there stays as it is.
        for masked in [
            "https://h/token/[REDACTED]",
            "(see https://h/token/[REDACTED]), next",
            "https://h/v2/[REDACTED]/x",
        ] {
            assert_eq!(redact_url_credentials(masked), masked);
        }
        // Every kind of credential in one URL.
        assert_eq!(
            redact_url_credentials(
                "https://user:secret@rpc.example/v2/abcdef0123456789abcd?api_key=mykey"
            ),
            "https://***@rpc.example/v2/[REDACTED]?api_key=[REDACTED]"
        );
        // After a secret prefix, the whole segment, however short and
        // whatever it holds.
        for (url, masked) in [
            ("https://h/token/short", "https://h/token/[REDACTED]"),
            (
                "https://h/TOKEN/abc123/rest",
                "https://h/TOKEN/[REDACTED]/rest",
            ),
            (
                "https://h/apikey/my%2Bkey!tail",
                "https://h/apikey/[REDACTED]",
            ),
            ("https://h/api-key/k1", "https://h/api-key/[REDACTED]"),
            (
                "https://h/token/a.b~c?x=1",
                "https://h/token/[REDACTED]?x=1",
            ),
            ("(https://h/token/abc123)", "(https://h/token/[REDACTED])"),
            ("[https://h/apikey/k];", "[https://h/apikey/[REDACTED]];"),
            ("{https://h/token/k},", "{https://h/token/[REDACTED]},"),
        ] {
            assert_eq!(redact_url_credentials(url), masked, "{url}");
        }
        // Punctuation inside a segment, or before `/`, `?` or `#`, belongs to
        // the key: only a URL that ends in its path gives back the characters
        // closing the text around it.
        for (url, masked) in [
            (
                "https://rpc.example/apikey/a,b;c)d",
                "https://rpc.example/apikey/[REDACTED]",
            ),
            (
                "(https://rpc.example/apikey/a,b;c)",
                "(https://rpc.example/apikey/[REDACTED])",
            ),
            (
                "https://rpc.example/apikey/,leading/rest",
                "https://rpc.example/apikey/[REDACTED]/rest",
            ),
            (
                "https://rpc.example/apikey/secret)?x=1",
                "https://rpc.example/apikey/[REDACTED]?x=1",
            ),
            (
                "https://rpc.example/token/secret);#frag",
                "https://rpc.example/token/[REDACTED]#frag",
            ),
            (
                "https://rpc.example/apikey/),/next",
                "https://rpc.example/apikey/[REDACTED]/next",
            ),
            (
                "https://rpc.example/apikey/)?a=1",
                "https://rpc.example/apikey/[REDACTED]?a=1",
            ),
            (
                "https://rpc.example/v2/01234567,89abcdef)",
                "https://rpc.example/v2/[REDACTED])",
            ),
            (
                "https://rpc.example/v2/01234567,89abcdef/sub",
                "https://rpc.example/v2/[REDACTED]/sub",
            ),
        ] {
            assert_eq!(redact_url_credentials(url), masked, "{url}");
        }
        // After a versioned prefix, a long segment goes whole: percent
        // escapes and punctuation included.
        assert_eq!(
            redact_url_credentials("https://h/v2/0123456789abcdef%2Btail"),
            "https://h/v2/[REDACTED]"
        );
        assert_eq!(
            redact_url_credentials("https://h/V3/0123456789abcdef.json/x"),
            "https://h/V3/[REDACTED]/x"
        );
        // Versioned REST paths are not keys, and an empty segment after a
        // secret prefix, or one holding only the characters that close the
        // text around the URL, holds nothing to mask.
        for kept in [
            "http://localhost:8545/v2/blocks",
            "https://rpc.example/v2/blocks)",
            "https://rpc.example/apikey/),",
            "https://api.example/v3/health",
            "https://api.example/v2/eth/v1/beacon",
            "https://api.example/v2/0123456789abcde",
            "https://api.example/blocks/0123456789abcdef0123",
            "https://api.example/token/",
            "https://api.example/token//x",
        ] {
            assert!(
                matches!(redact_url_credentials(kept), Cow::Borrowed(_)),
                "{kept}"
            );
        }
    }

    #[test]
    fn a_url_inside_a_query_value_is_redacted_too() {
        assert_eq!(
            redact_url_credentials("http://proxy/?target=https://u:p@h/v3/0123456789abcdef0123"),
            "http://proxy/?target=https://***@h/v3/[REDACTED]"
        );
    }

    #[test]
    fn json_web_tokens_are_masked_anywhere() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        assert_eq!(
            redact_url_credentials(&format!("engine token {jwt} rejected")),
            "engine token [REDACTED_JWT] rejected"
        );
        assert_eq!(
            redact_url_credentials(&format!("a={jwt},b={jwt}")),
            "a=[REDACTED_JWT],b=[REDACTED_JWT]"
        );
        assert_eq!(
            redact_url_credentials(&format!("https://h/cb?id_token={jwt}&x=1")),
            "https://h/cb?id_token=[REDACTED_JWT]&x=1"
        );
        // Too short to be a token.
        for kept in ["eyJabc.eyJdef.ghi", "eyJhbGciOiJIUzI1NiJ9 only", "eyJ"] {
            assert!(
                matches!(redact_url_credentials(kept), Cow::Borrowed(_)),
                "{kept}"
            );
        }
        // A token glued to what comes before it, or after a dotted word.
        assert_eq!(
            redact_url_credentials(&format!("Bearer%20{jwt}")),
            "Bearer%20[REDACTED_JWT]"
        );
        assert_eq!(
            redact_url_credentials(&format!("tok.{jwt}.tail")),
            "tok.[REDACTED_JWT].tail"
        );
        // A short header segment before a real token does not hide it.
        assert_eq!(
            redact_url_credentials("eyJshort.eyJaaaaaaaa.eyJbbbbbbbb.sigsigsig"),
            "eyJshort.[REDACTED_JWT]"
        );
    }

    #[test]
    fn jwt_redaction_takes_linear_time_on_hostile_input() {
        // Every `eyJ` used to rescan the run after it: quadratic on these.
        let started = std::time::Instant::now();
        let prefixes = "eyJ".repeat(30_000);
        assert!(matches!(
            redact_url_credentials(&prefixes),
            Cow::Borrowed(_)
        ));
        // Every segment is a valid part: 3333 tokens, then one segment and the
        // trailing dot.
        let parts = "eyJaaaaaaaa.".repeat(10_000);
        let redacted = redact_url_credentials(&parts);
        assert_eq!(redacted.matches(REDACTED_JWT).count(), 3333);
        assert!(
            redacted.ends_with("[REDACTED_JWT].eyJaaaaaaaa."),
            "{redacted:.80}"
        );
        let dotted_prefixes = "eyJ.".repeat(30_000);
        assert!(matches!(
            redact_url_credentials(&dotted_prefixes),
            Cow::Borrowed(_)
        ));
        // Linear work on ~120 KB takes microseconds; the quadratic scan took
        // seconds in debug builds.
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn url_and_bearer_redaction_takes_linear_time_on_hostile_input() {
        // Every URL used to rescan the rest of the text for a bearer token and
        // for its own end, and every bearer token for the next `://`:
        // quadratic on these. Linear work on 80-220 KB takes under 1 ms in
        // release and about 10 ms in debug builds; the quadratic scans took
        // 0.2-0.55 s in release and 1.3-13 s in debug.
        fn redact_timed(input: &str) -> Cow<'_, str> {
            let limit_ms = if cfg!(debug_assertions) { 250 } else { 50 };
            let started = std::time::Instant::now();
            let redacted = redact_url_credentials(input);
            let elapsed = started.elapsed();
            assert!(
                elapsed < std::time::Duration::from_millis(limit_ms),
                "{elapsed:?} on {input:.24}"
            );
            redacted
        }
        let urls = "a://".repeat(20_000);
        // Each URL's authority `a:` ends inside the next `://`, which starts
        // no URL then, so nothing here is a credential.
        assert!(matches!(redact_timed(&urls), Cow::Borrowed(_)));
        let bearers = "Bearer x ".repeat(20_000);
        assert_eq!(redact_timed(&bearers), "Bearer *** ".repeat(20_000));
        // A credential of the other kind far away is found once, not again for
        // every URL or token before it.
        assert_eq!(
            redact_timed(&format!("{urls} Bearer x")),
            format!("{urls} Bearer ***")
        );
        assert_eq!(
            redact_timed(&format!("{bearers}https://u:p@h")),
            format!("{}https://***@h", "Bearer *** ".repeat(20_000))
        );
        // Where a token ends, judged at its start, at every character in it
        // that cannot be part of a name and at every escaped tab: each looks
        // at the one name after it, and at the blanks after that name only
        // when it is a secret field's.
        let names = "Bearer secret ".repeat(20_000);
        assert_eq!(redact_timed(&names), "Bearer *** ".repeat(20_000));
        let tabs = format!("Bearer x{}", "\\tsecret".repeat(20_000));
        assert_eq!(redact_timed(&tabs), "Bearer ***");
        let amps = format!("Bearer x{}", "&secret\\t".repeat(20_000));
        assert_eq!(redact_timed(&amps), "Bearer ***");
        let pipes = format!("Bearer x{}", "|secret\\tésecret".repeat(20_000));
        assert_eq!(redact_timed(&pipes), "Bearer ***");
        let blanks = format!("Bearer secret{}x", "\\t".repeat(100_000));
        assert_eq!(redact_timed(&blanks), "Bearer ***");
    }

    #[test]
    fn secret_field_names_are_recognized() {
        for name in [
            "jwt",
            "jwt_secret",
            "execution_jwt_secret",
            "authorization",
            "proxy_authorization",
            "proxy-authorization",
            "bearer_token",
            "access_token",
            "api_key",
            "keymanager_token",
            "password",
            "passphrase",
            "keystore_password",
            "voting_keystore_password",
            "mnemonic",
            "seed",
            "secret_key",
            "private_key",
            "bls_secret_key",
            "xmss_secret_key",
            "signing_key",
            "tls_private_key",
            "client_identity_password",
            "web3signer_auth",
            "web3signer_tls_key",
            "client_secret",
            "rpc_token",
            "db_password",
            "node.private_key",
            "JWT_Secret",
        ] {
            assert!(is_secret_field(name), "{name}");
        }
        for name in [
            "pubkey",
            "public_key",
            "validator_pubkey",
            "storage_key",
            "state_key",
            "enr_key",
            "peer_key",
            "node_id",
            "node_key",
            "key",
            "token",
            "jwt_secret_path",
            "jwtsecret",
            "secrets_dir",
            "seed_peers",
            "graffiti",
            "",
        ] {
            assert!(!is_secret_field(name), "{name}");
        }
    }

    #[test]
    fn percent_encoded_secret_names_are_read_as_the_server_reads_them() {
        for url in [
            "https://relay.example/x?%61pi_key=SECRET&b=1",
            "https://relay.example/x?api%5Fkey=SECRET&b=1",
            "https://relay.example/x?API%5fKEY=SECRET&b=1",
            "https://relay.example/x?b=1&%74%6F%6B%65%6E=SECRET",
            "https://relay.example/x#%61ccess_token=SECRET",
            "https://relay.example/%74oken/SECRET/rest",
            "https://relay.example/api%2Dkey/SECRET",
        ] {
            let redacted = redact_url_credentials(url);
            assert!(!redacted.contains("SECRET"), "{url} -> {redacted}");
            assert!(redacted.contains(REDACTED), "{url} -> {redacted}");
        }
        // Decoded once, as a server decodes it; a `%` that escapes nothing
        // stays.
        for url in [
            "https://relay.example/x?%2561pi_key=v",
            "https://relay.example/x?100%=v",
            "https://relay.example/x?%zzkey=v",
        ] {
            assert_eq!(redact_url_credentials(url), url);
        }
        assert_eq!(percent_decoded("%61pi%5Fkey"), "api_key");
        assert_eq!(percent_decoded("%e9%"), "\u{fffd}%");
    }

    #[test]
    fn endpoint_urls_keep_only_scheme_host_port_and_a_masked_path() {
        let cases = [
            ("http://localhost:8551", "http://localhost:8551"),
            ("  http://el:8551/  ", "http://el:8551/"),
            (
                "https://user:pass@beacon.example:5052/",
                "https://beacon.example:5052/",
            ),
            ("https://token@beacon.example", "https://beacon.example"),
            ("https://u:p@ss@host/x", "https://host/x"),
            (
                "https://checkpoint.example/?api_key=abc&network=hoodi",
                "https://checkpoint.example/",
            ),
            ("https://h/path#token=abc", "https://h/path"),
            (
                "https://eth-mainnet.g.alchemy.com/v2/AbCdEfGhIjKlMnOpQrSt",
                "https://eth-mainnet.g.alchemy.com/v2/[REDACTED]",
            ),
            ("https://h/eth/v2/beacon", "https://h/eth/v2/beacon"),
            (
                "https://relay.example/apikey/s3cr.et-with_punct/x",
                "https://relay.example/apikey/[REDACTED]/x",
            ),
            ("https://h/token/k", "https://h/token/[REDACTED]"),
            (
                "http://clickhouse:8123/?user=default&password=hunter2",
                "http://clickhouse:8123/",
            ),
            ("http://web3signer:9000\x1b[31m", "http://web3signer:9000"),
            // Secret assignments and bearer tokens outside the query too.
            (
                "https://host/x;password=alpha",
                "https://host/x;password=[REDACTED]",
            ),
            (
                "https://user:pass@host/x;password=alpha?token=beta",
                "https://host/x;password=[REDACTED]",
            ),
            (
                r#"https://host/x;password="alpha beta""#,
                r#"https://host/x;password="[REDACTED]""#,
            ),
            (
                "jwt_secret=alpha https://host/x Bearer beta",
                "jwt_secret=[REDACTED] https://host/x Bearer ***",
            ),
            // A host named like a secret field loses its port: `seed:5052`
            // reads as an assignment.
            ("http://seed:5052/x", "http://seed:[REDACTED]"),
        ];
        for (input, expected) in cases {
            assert_eq!(redact_endpoint_url(input), expected, "{input}");
        }
        // Not a URL: free text, credentials masked.
        assert_eq!(redact_endpoint_url("Bearer abc"), "Bearer ***");
        assert_eq!(redact_endpoint_url("localhost:5052"), "localhost:5052");
        // Secret assignments too, a bearer token's included, and a padded
        // token masked whole.
        for (input, expected) in [
            ("Bearer jwt_secret=alpha", "Bearer jwt_secret=[REDACTED]"),
            (
                r#"Bearer jwt_secret="alpha""#,
                r#"Bearer jwt_secret="[REDACTED]""#,
            ),
            ("Bearer alpha-secret=", "Bearer ***"),
            ("password=hunter2", "password=[REDACTED]"),
            ("127.0.0.1:5052", "127.0.0.1:5052"),
        ] {
            assert_eq!(redact_endpoint_url(input), expected, "{input}");
        }
        // A JWT in the path is masked too.
        let jwt = format!(
            "eyJ{}.eyJ{}.{}",
            "a".repeat(10),
            "b".repeat(10),
            "c".repeat(10)
        );
        assert_eq!(
            redact_endpoint_url(&format!("https://h/x/{jwt}")),
            format!("https://h/x/{REDACTED_JWT}")
        );
    }

    #[test]
    fn bounded_copies_are_cleaned_before_they_are_cut() {
        assert_eq!(truncate_text("short", 10), "short");
        assert_eq!(truncate_text("abcdefghij", 8), "abcde...");
        // Never cuts inside a character.
        assert_eq!(truncate_text("ééééé", 6), "é...");
        let long = format!("https://u:p@h/?token=x {}", "a".repeat(MAX_TEXT_BYTES));
        let bounded = clean_bounded(&long);
        assert!(bounded.len() <= MAX_TEXT_BYTES);
        assert!(bounded.starts_with("https://***@h/?token=[REDACTED] "));
    }
}
