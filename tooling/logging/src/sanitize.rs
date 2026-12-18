//! Defenses for untrusted text (peer client names, URLs, error strings) that ends
//! up in log lines.
//!
//! [`sanitize_inline`] removes everything a terminal could interpret, so a value
//! can neither recolor the screen, set the window title, nor start a forged log
//! line. [`redact_url_credentials`] masks secrets that operators often paste into
//! endpoint URLs, and tokens found anywhere in text. [`is_secret_field`] names
//! the fields whose whole value is a secret.

use std::{borrow::Cow, fmt, iter::Peekable, str::CharIndices};

use crate::taint::{
    Mask, apply_masks, before_blanks, clean_untrusted, compose_masks, cuts_before_assignment,
    escaped_blank_ends_value, is_name_char, past_blanks, past_padded_assignments,
    past_repeated_schemes, secret_assignment_starts, union_of_masks,
};

/// What replaces a secret query parameter, API-key path segment or secret
/// field value.
pub const REDACTED: &str = "[REDACTED]";
/// What replaces a JSON Web Token found in text.
pub const REDACTED_JWT: &str = "[REDACTED_JWT]";

/// URL query and fragment parameters whose value is a credential, compared
/// without regard to case.
pub(crate) const SECRET_URL_PARAMS: &[&str] = &[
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
pub(crate) const SECRET_PATH_PREFIXES: &[&str] = &["apikey", "api-key", "token"];

/// Path segments after which RPC providers put an API key: Alchemy's
/// `/v2/<key>`, Infura's `/v3/<key>`. Versioned REST paths use them too
/// (`/v2/blocks`), so the segment after them is masked only when it is at
/// least [`MIN_PATH_API_KEY_LEN`] characters long. Compared without regard to
/// case.
pub(crate) const VERSIONED_PATH_PREFIXES: &[&str] = &["v2", "v3"];

/// Shortest segment taken for an API key after one of
/// [`VERSIONED_PATH_PREFIXES`]; shorter segments are path words.
const MIN_PATH_API_KEY_LEN: usize = 16;

/// Field names whose value is a secret, matched whole or as the last part of a
/// name (`db_password`, `node.private_key`, `voting_keystore_password`),
/// without regard to case. `key` and `token` alone are not secrets
/// (`storage_key`, `public_key`, `validator_pubkey`, `enr_key`), and neither
/// are paths to a secret (`jwt_secret_path`, `secrets_dir`).
pub(crate) const SECRET_FIELD_NAMES: &[&str] = &[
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

/// `ESC [` with its `ESC` written out, as `{:?}`, JSON and shells write it.
const WRITTEN_CSI_STARTS: [&str; 3] = ["\\u{1b}[", "\\u001b[", "\\x1b["];

/// Length of the written-out `ESC [` ([`WRITTEN_CSI_STARTS`]) that `bytes`
/// starts with, if it does.
fn written_csi_len(bytes: &[u8]) -> Option<usize> {
    WRITTEN_CSI_STARTS
        .iter()
        .find(|start| {
            bytes
                .get(..start.len())
                .is_some_and(|bytes| bytes.eq_ignore_ascii_case(start.as_bytes()))
        })
        .map(|start| start.len())
}

/// Whether `s` holds anything [`sanitize_inline`] would change.
fn needs_sanitizing(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.iter().enumerate().any(|(index, &byte)| {
        byte < 0x20
            || byte == 0x7f
            || (byte == b'\\' && written_csi_len(&bytes[index..]).is_some())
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
/// A CSI sequence whose `ESC` is written out (`\u{1b}[0m`, what `{:?}` makes
/// of styled text) goes too.
///
/// What is dropped leaves nothing behind, so a name or value it split reads
/// whole again (`pass\x1b[0mword=x` is `password=x`), and an escape takes its
/// whole final character, as a terminal does. Nothing goes in where something
/// was dropped: a secret's name it joined to the word before it
/// (`failed\x1b[0mpassword=x`) is still read where it starts by
/// [`clean_untrusted`], which every caller that writes untrusted text out
/// runs instead of this.
pub fn sanitize_inline<W: fmt::Write + ?Sized>(s: &str, out: &mut W) -> fmt::Result {
    if !needs_sanitizing(s) {
        return out.write_str(s);
    }
    strip(s, out, &mut Alignment::default())
}

/// A place in text [`sanitize_with_cuts`] cleaned where something was
/// dropped, right before a character it kept or at the end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Cut {
    /// Byte offset in the cleaned text of the character kept after it, or the
    /// text's length.
    pub(crate) at: usize,
    /// The characters a field's name may hold ([`is_name_char`]) that the
    /// escape sequences dropped there took, each one's after its introducer,
    /// in order: a terminal takes them with the sequence, but an escape cut
    /// off right before a word (`ESC [ password=x`) takes that word's first
    /// letters. Every sequence's are kept: the one that cut a name may have
    /// a whole one (a color reset, `ESC [0m`) after it.
    pub(crate) taken: String,
}

/// How text and what stripping leaves of it line up.
#[derive(Debug, Default)]
struct Alignment {
    /// Every place something was dropped, in order ([`Sanitized::cuts`]).
    cuts: Vec<Cut>,
    /// Where each run of bytes kept one for one starts, in the text as it
    /// came and in the cleaned text, in order. A run of `\r`, `\n` and `\t`
    /// is the space it becomes.
    runs: Vec<(usize, usize)>,
}

impl Alignment {
    /// Records that the byte at `from` was kept, at `to` in the cleaned text.
    fn kept(&mut self, from: usize, to: usize) {
        let in_last_run = self
            .runs
            .last()
            .is_some_and(|&(run_from, run_to)| from - run_from == to - run_to);
        if !in_last_run {
            self.runs.push((from, to));
        }
    }
}

/// What [`sanitize`] makes of a text, and how the two line up.
pub(crate) struct Sanitized<'a> {
    pub(crate) text: Cow<'a, str>,
    /// Where something was dropped, in order. What was dropped before a run
    /// of `\r`, `\n` and `\t` is reported nowhere, since the space that run
    /// becomes ends the word before it; what was dropped after one is
    /// reported after that space.
    pub(crate) cuts: Vec<Cut>,
    /// See [`Alignment::runs`]; empty when nothing was cleaned.
    runs: Vec<(usize, usize)>,
}

impl Sanitized<'_> {
    /// `masks` over the text as it came (in order, none overlapping another)
    /// as masks over the cleaned text: each covers what is left of what it
    /// covered, and is gone when nothing is.
    pub(crate) fn masks_over_cleaned(&self, mut masks: Vec<Mask>) -> Vec<Mask> {
        for mask in &mut masks {
            mask.start = self.cleaned_offset(mask.start);
            mask.end = self.cleaned_offset(mask.end);
        }
        masks.retain(|mask| mask.start < mask.end);
        masks
    }

    /// Where the byte at `from` in the text as it came is in the cleaned
    /// text, or, when it was dropped, where the next one kept is.
    fn cleaned_offset(&self, from: usize) -> usize {
        let next_run = self.runs.partition_point(|&(run_from, _)| run_from <= from);
        let Some(run) = next_run.checked_sub(1) else {
            return 0;
        };
        let (run_from, run_to) = self.runs[run];
        let run_end = self
            .runs
            .get(next_run)
            .map_or(self.text.len(), |&(_, to)| to);
        (run_to + (from - run_from)).min(run_end)
    }
}

/// [`sanitize`], and how what it leaves lines up with `s`.
pub(crate) fn sanitize_with_cuts(s: &str) -> Sanitized<'_> {
    if !needs_sanitizing(s) {
        return Sanitized {
            text: Cow::Borrowed(s),
            cuts: Vec::new(),
            runs: Vec::new(),
        };
    }
    let mut text = String::with_capacity(s.len());
    let mut alignment = Alignment::default();
    // Writing to a String never fails.
    let _ = strip(s, &mut text, &mut alignment);
    Sanitized {
        text: Cow::Owned(text),
        cuts: alignment.cuts,
        runs: alignment.runs,
    }
}

/// [`sanitize_inline`]'s one pass, recording in `alignment` what it keeps and
/// every place it dropped something.
fn strip<W: fmt::Write + ?Sized>(s: &str, out: &mut W, alignment: &mut Alignment) -> fmt::Result {
    let mut chars = s.char_indices().peekable();
    let mut pending_space = false;
    let mut written = 0;
    // Whether something was dropped since the last character written or
    // blank, and the name characters the escape sequences among it took.
    let mut dropped = false;
    let mut taken = String::new();
    while let Some((index, c)) = chars.next() {
        match c {
            '\r' | '\n' | '\t' => {
                if !pending_space {
                    alignment.kept(index, written);
                }
                pending_space = true;
                dropped = false;
                taken.clear();
            }
            ESC => {
                dropped = true;
                match chars.peek().map(|&(_, c)| c) {
                    // CSI: parameters and intermediates, then one final byte in 0x40..=0x7e.
                    Some('[') => {
                        chars.next();
                        skip_csi(&mut chars, &mut taken);
                    }
                    // OSC, DCS, SOS, PM, APC: a string ended by BEL or ST.
                    Some(']' | 'P' | 'X' | '^' | '_') => skip_string(&mut chars),
                    // Two-character escapes (`ESC c`, `ESC 7`, ...): drop both.
                    Some(c) => {
                        chars.next();
                        if is_name_char(c) {
                            taken.push(c);
                        }
                    }
                    None => {}
                }
            }
            '\\' if let Some(len) = written_csi_len(&s.as_bytes()[index..]) => {
                dropped = true;
                // Past the rest of it, all ASCII.
                chars.by_ref().take(len - 1).for_each(drop);
                skip_csi(&mut chars, &mut taken);
            }
            C1_CSI => {
                dropped = true;
                skip_csi(&mut chars, &mut taken);
            }
            c if C1_STRING_STARTS.contains(&c) => {
                dropped = true;
                skip_string(&mut chars);
            }
            c if is_control(c) => dropped = true,
            c => {
                if pending_space {
                    out.write_char(' ')?;
                    written += 1;
                }
                alignment.kept(index, written);
                if dropped {
                    alignment.cuts.push(Cut {
                        at: written,
                        taken: std::mem::take(&mut taken),
                    });
                }
                pending_space = false;
                dropped = false;
                out.write_char(c)?;
                written += c.len_utf8();
            }
        }
    }
    if pending_space {
        out.write_char(' ')?;
        written += 1;
    }
    if dropped {
        alignment.cuts.push(Cut { at: written, taken });
    }
    Ok(())
}

/// Past the rest of a CSI sequence, its final byte included, adding to
/// `taken` the characters of it a field's name may hold.
fn skip_csi(chars: &mut Peekable<CharIndices<'_>>, taken: &mut String) {
    for (_, c) in chars {
        if is_name_char(c) {
            taken.push(c);
        }
        if ('\x40'..='\x7e').contains(&c) {
            return;
        }
    }
}

fn skip_string(chars: &mut Peekable<CharIndices<'_>>) {
    while let Some((_, c)) = chars.next() {
        match c {
            BEL | C1_ST => return,
            ESC if chars.peek().is_some_and(|&(_, next)| next == '\\') => {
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
///   `&token=...`, see [`SECRET_URL_PARAMS`]) becomes [`REDACTED`], up to
///   where the parameter ends (its `&`, the `#` that ends a query, or the
///   end of the URL), a URL it holds included (`?token=https://h/x`); a URL
///   inside a parameter that is no secret has its own credentials masked;
/// - the URL path segment after `apikey`, `api-key` or `token` becomes
///   [`REDACTED`], whatever its length or characters; the one after `v2` or
///   `v3` (an RPC provider's API key: `/v2/<key>`, `/v3/<key>`) does when it
///   is at least 16 characters long, so short path words (`/v2/blocks`) stay.
///   A segment ends at `/`, `?` or `#`, or where the URL ends (at a quote, an
///   angle bracket or a blank); when the URL ends in its path, the `)`, `]`,
///   `}`, `,` and `;` that end its last segment close the text around it and
///   stay after the mask;
/// - the token after `Bearer` and its spaces or tabs becomes `***`, wherever
///   the word is, at the end of a URL's path too (`https://h/x-Bearer abc`,
///   see [`bearer_masks`]), up to where an assignment to a secret field with
///   a value starts (`Bearer abc\tjwt_secret=x`, see [`bearer_token_end`]).
///   A scheme word written again before the token, with its blanks
///   (`Bearer Bearer abc`, `Bearer Basic abc`), may be the token itself, so
///   it is masked with the token after all of them
///   ([`past_repeated_schemes`](crate::taint::past_repeated_schemes)):
///   `Bearer ***` either way.
///   One that starts right after the blanks (`Bearer jwt_secret="x"`) is no
///   token and stays whole, for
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
    apply_masks(
        s,
        &union_of_masks(&url_credential_masks(s), &bearer_masks(s)),
    )
}

/// What [`redact_url_credentials`] masks in `s`, in order, but for the bearer
/// tokens only [`bearer_masks`] finds: those after a bearer word a URL's path
/// ends in, which the URL takes in here.
pub(crate) fn url_credential_masks(s: &str) -> Vec<Mask> {
    let urls = url_and_bearer_masks(s);
    let masked = apply_masks(s, &urls);
    let jwts = jwt_masks(&masked);
    compose_masks(&urls, &masked, &jwts)
}

/// What [`url_credential_masks`] masks in `s`, in order, but for JSON Web
/// Tokens: what [`scan_urls_and_bearers`] finds reading URLs and bearer tokens
/// in turn, and what it finds reading the URLs alone. Read in turn, a token
/// takes in the start of a URL right after the bearer word and may end inside
/// one of its secrets, since a `,` or a `;` ends a token but no such secret
/// (`Bearer https://h/?key=a,b`): the URLs read alone show where that ends. A
/// token that ends at or inside such a secret runs on past it, to where its
/// own scan ends what follows, so the bearer word is left with one mask after
/// it, which a second pass keeps.
///
/// Linear: two scans, then one pass over what they found, and no byte scanned
/// again for a token that runs on.
fn url_and_bearer_masks(s: &str) -> Vec<Mask> {
    let (urls, _) = scan_urls_and_bearers(s, None);
    let first_bearer = find_bearer(s, 0);
    if first_bearer.is_none() {
        return urls;
    }
    let (urls_in_turn, mut tokens) = scan_urls_and_bearers(s, first_bearer);
    let mut next_url = 0;
    for token in &mut tokens {
        // Right after the character the token was cut at too, when the
        // secret takes in the assignment it was cut before.
        while let Some(url) = urls.get(next_url).filter(|url| url.start <= token.end + 1) {
            if url.end > token.end {
                token.end = bearer_token_end(s, url.end);
            }
            next_url += 1;
        }
    }
    union_of_masks(&tokens, &union_of_masks(&urls, &urls_in_turn))
}

/// The credentials of the URLs in `s` and its bearer tokens, each in order,
/// read in turn: a URL or a token starts only past the one before it.
/// `next_bearer` is the first bearer token ([`find_bearer`]), or `None` to
/// read the URLs alone.
///
/// A URL whose query or fragment the next URL's scheme cuts short
/// (`?token=https://h/x`) still has the rest of its parameters read as its
/// own ([`CutParams`]), so a secret one is masked whole, the URL it holds
/// included, while the next URL is read on its own too. An authority that
/// runs on into the next URL (`https://one&more=https://two`) ends where that
/// URL's scheme starts.
///
/// One pass, linear in the length of `s`: the next `://` and the next bearer
/// token are searched for again only once the cursor has passed the ones found
/// before (never once a search found none), and a URL's end only up to the
/// next `://`, so no byte is scanned again for every URL or token before it.
fn scan_urls_and_bearers(
    s: &str,
    mut next_bearer: Option<(usize, usize)>,
) -> (Vec<Mask>, Vec<Mask>) {
    // Byte offset in `s` of the first `://` at or after some earlier cursor, as
    // `next_bearer` is of the first bearer token; `None` when there is none.
    let mut next_url = s.find("://");
    let mut masks = Vec::new();
    let mut tokens = Vec::new();
    let mut cut_params = CutParams::new(s);

    let mut pos = 0;
    while pos < s.len() {
        next_url = next_url_from(s, pos, next_url);
        next_bearer = next_bearer_from(s, pos, next_bearer);
        match (next_url, next_bearer) {
            (Some(url), bearer) if bearer.is_none_or(|(bearer, _)| url < bearer) => {
                let authority_start = url + 3;
                let mut authority_end = s[authority_start..]
                    .find(|c: char| matches!(c, '/' | '?' | '#') || c.is_whitespace() || c == '"')
                    .map_or(s.len(), |len| authority_start + len);
                // A `/` ends the authority, so one that runs on into the next
                // URL stops inside its `://`: it ends where that URL's scheme
                // starts instead, as a cut query or fragment does, and that
                // URL is the next round's
                // (`?next=https://one&more=https://user:pass@two`).
                let next_url_colon = (authority_end > authority_start
                    && s.as_bytes()[authority_end - 1..].starts_with(b"://"))
                .then(|| authority_end - 1);
                if let Some(colon) = next_url_colon {
                    authority_end = colon - url_scheme(&s[authority_start..colon]).len();
                }
                let authority = &s[authority_start..authority_end];
                match authority.rfind('@') {
                    // `enode://<node id>@host:port` names a peer and must stay readable.
                    Some(at)
                        if url_scheme(&s[pos..url]).eq_ignore_ascii_case("enode")
                            && !authority[..at].contains(':') => {}
                    Some(at) => masks.push(Mask::new(authority_start, authority_start + at, "***")),
                    None => {}
                }
                pos = authority_end;
                if let Some(colon) = next_url_colon {
                    // No `://` lies between the two, so that one is the next.
                    next_url = Some(colon);
                    continue;
                }
                // The URL's path, query and fragment, up to where the URL ends
                // or the next URL's scheme starts (that URL is the next round's).
                // The authority ends before the next `://`, so the URL's end is
                // searched for only before it.
                next_url = next_url_from(s, pos, next_url);
                let (tail_end, cut_by_url) = match next_url {
                    Some(next) => match s[pos..next].find(ends_url) {
                        Some(len) => (pos + len, false),
                        None => (next - url_scheme(&s[pos..next]).len(), true),
                    },
                    None => {
                        let end = s[pos..].find(ends_url).map_or(s.len(), |len| pos + len);
                        (end, false)
                    }
                };
                mask_url_tail(&mut masks, &s[pos..tail_end], pos);
                if cut_by_url {
                    cut_params.read_on(pos, tail_end);
                }
                pos = tail_end;
            }
            (_, Some((_, token_start))) => {
                pos = mask_bearer_token(&mut tokens, s, token_start);
            }
            (_, None) => pos = s.len(),
        }
    }
    (union_of_masks(&masks, &cut_params.into_masks()), tokens)
}

/// The parameters of URLs whose query or fragment the next URL's scheme cuts
/// short, read on past the cut to where the URL ends (a blank, a quote, an
/// angle bracket or a backtick: [`ends_url`]), as the server reads them: the
/// parameter open at the cut runs on to its `&` (or the `#` that ends a
/// query), the URL it holds included, and the parameters after it are the
/// outer URL's own. Each secret one's value ([`SECRET_URL_PARAMS`]) is
/// masked whole with [`REDACTED`]. The next URL is still read on its own, so
/// one inside a parameter that is no secret keeps its own credentials
/// masked and the rest readable, and the outer URL's path rules never reach
/// it.
///
/// Linear over every URL in the text, however deep they nest: URLs cut short
/// in one run of text share its end, so each search below goes on from where
/// the last one stopped ([`NextByte`]), and each stretch of parameters is
/// read once, not once for every URL around it. Parameters read in a query
/// (split at `&` up to the next `#`) are remembered by where they start and
/// end, those read in a fragment (split at `&` only, to the run's end) by
/// where they start; the first parameter after a `#` by that `#`.
struct CutParams<'a> {
    s: &'a str,
    /// Where the run of text a URL cut short at some cursor spans ends.
    run_end: Option<(usize, usize)>,
    /// The first `&` and `#` at or after a cut.
    amp_at_cut: NextByte,
    hash_at_cut: NextByte,
    /// The first `#` at or after an `&` a query's parameter ends at.
    hash_after_amp: NextByte,
    /// The first `&` and `=` after a `#` a fragment starts at.
    amp_after_hash: NextByte,
    eq_after_hash: NextByte,
    /// A query's parameters read, between an `&` and the `#` or run end after it.
    query_read: Option<(usize, usize)>,
    /// A fragment's parameters read, from an `&` to the end of a run.
    fragment_read: Option<(usize, usize)>,
    /// The last `#` whose fragment's first parameter was read.
    hash_read: Option<usize>,
    /// What was masked, in no order.
    masks: Vec<Mask>,
}

impl<'a> CutParams<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            s,
            run_end: None,
            amp_at_cut: NextByte::new(b'&'),
            hash_at_cut: NextByte::new(b'#'),
            hash_after_amp: NextByte::new(b'#'),
            amp_after_hash: NextByte::new(b'&'),
            eq_after_hash: NextByte::new(b'='),
            query_read: None,
            fragment_read: None,
            hash_read: None,
            masks: Vec::new(),
        }
    }

    /// Where the URL whose tail starts at `pos` ends: the first character at
    /// or after it that ends a URL ([`ends_url`]), or the end of the text.
    fn run_end(&mut self, pos: usize) -> usize {
        match self.run_end {
            Some((from, end)) if from <= pos && pos <= end => end,
            _ => {
                let end = self.s[pos..]
                    .find(ends_url)
                    .map_or(self.s.len(), |len| pos + len);
                self.run_end = Some((pos, end));
                end
            }
        }
    }

    /// Reads on the parameters of the URL whose tail (path, query and
    /// fragment) starts at `pos` and is cut short at `cut`, where the next
    /// URL's scheme starts. A tail cut inside its path has none to read on.
    fn read_on(&mut self, pos: usize, cut: usize) {
        let s = self.s;
        let tail = &s[pos..cut];
        let Some(start) = tail.find(['?', '#']).map(|at| pos + at) else {
            return;
        };
        let fragment = match s.as_bytes()[start] {
            b'#' => Some(start),
            _ => s[start..cut].find('#').map(|at| start + at),
        };
        // The parameter open at the cut starts past the last `&`, or past the
        // `?` or `#` the parameters start at, before it.
        let opened_at = fragment.unwrap_or(start);
        let open = s[opened_at + 1..cut]
            .rfind('&')
            .map_or(opened_at + 1, |at| opened_at + 1 + at + 1);
        let run_end = self.run_end(pos);
        let next_amp = self.amp_at_cut.from(s, cut).min(run_end);
        let open_ends = match fragment {
            Some(_) => next_amp,
            None => next_amp.min(self.hash_at_cut.from(s, cut).min(run_end)),
        };
        // A name holds no `://`, so the open parameter's is before the cut.
        if let Some(eq) = s[open..cut].find('=').map(|at| open + at)
            && is_secret_url_param(&s[open..eq])
        {
            self.masks.push(Mask::new(eq + 1, open_ends, REDACTED));
        }
        if open_ends == run_end {
            return;
        }
        match (fragment, s.as_bytes()[open_ends]) {
            (None, b'#') => self.read_fragment_after_hash(open_ends, run_end),
            (None, _) => self.read_query_after_amp(open_ends, run_end),
            (Some(_), _) => self.read_fragment_after_amp(open_ends, run_end),
        }
    }

    /// Reads a query's parameters after the `&` at `amp`, up to the `#` that
    /// ends the query, then the fragment after it.
    fn read_query_after_amp(&mut self, amp: usize, run_end: usize) {
        let s = self.s;
        let hash = self.hash_after_amp.from(s, amp).min(run_end);
        let read = self
            .query_read
            .is_some_and(|(from, to)| from <= amp && amp < to);
        if !read {
            mask_url_params(&mut self.masks, &s[amp + 1..hash], amp + 1);
            self.query_read = Some((amp, hash));
        }
        if hash < run_end {
            self.read_fragment_after_hash(hash, run_end);
        }
    }

    /// Reads a fragment's parameters after the `#` at `hash` that starts it:
    /// its first, which ends at the next `&`, then the others.
    fn read_fragment_after_hash(&mut self, hash: usize, run_end: usize) {
        let s = self.s;
        let amp = self.amp_after_hash.from(s, hash + 1).min(run_end);
        if self.hash_read != Some(hash) {
            self.hash_read = Some(hash);
            let eq = self.eq_after_hash.from(s, hash + 1);
            if eq < amp && is_secret_url_param(&s[hash + 1..eq]) && eq + 1 < amp {
                self.masks.push(Mask::new(eq + 1, amp, REDACTED));
            }
        }
        if amp < run_end {
            self.read_fragment_after_amp(amp, run_end);
        }
    }

    /// Reads a fragment's parameters after the `&` at `amp`, to the end of
    /// the run.
    fn read_fragment_after_amp(&mut self, amp: usize, run_end: usize) {
        let read = self
            .fragment_read
            .is_some_and(|(from, end)| end == run_end && from <= amp);
        if !read {
            mask_url_params(&mut self.masks, &self.s[amp + 1..run_end], amp + 1);
            self.fragment_read = Some((amp, run_end));
        }
    }

    /// What was masked, in order, overlapping masks made one.
    fn into_masks(mut self) -> Vec<Mask> {
        self.masks.sort_by_key(|mask| mask.start);
        let mut merged: Vec<Mask> = Vec::with_capacity(self.masks.len());
        for mask in self.masks {
            match merged.last_mut() {
                Some(last) if mask.start < last.end => last.end = last.end.max(mask.end),
                _ => merged.push(mask),
            }
        }
        merged
    }
}

/// The first `byte` of a text at or after an offset, or the text's length
/// when there is none, remembered: asked about offsets that only move
/// forward, it searches on only from past its last answer, so each byte is
/// looked at once. Asked about one before where it last searched from, it
/// searches again from there.
struct NextByte {
    byte: u8,
    /// Where the last search started and what it found.
    last: Option<(usize, usize)>,
}

impl NextByte {
    fn new(byte: u8) -> Self {
        Self { byte, last: None }
    }

    fn from(&mut self, s: &str, from: usize) -> usize {
        match self.last {
            Some((searched_from, found)) if searched_from <= from && from <= found => found,
            _ => {
                let found = s.as_bytes()[from..]
                    .iter()
                    .position(|&byte| byte == self.byte)
                    .map_or(s.len(), |at| from + at);
                self.last = Some((from, found));
                found
            }
        }
    }
}

/// The bearer tokens in `s`, in order, read without regard to URLs: a bearer
/// word that ends a URL's path (`https://h/x-Bearer abc`), which
/// [`url_credential_masks`] takes in with the URL, still has the token after
/// it masked. [`redact_url_credentials`] and the full cleaner
/// ([`redact_credentials`](crate::taint::redact_credentials)) both add these
/// to what the URL rules mask.
pub(crate) fn bearer_masks(s: &str) -> Vec<Mask> {
    let mut masks = Vec::new();
    let mut from = 0;
    while let Some((_, token_start)) = find_bearer(s, from) {
        from = mask_bearer_token(&mut masks, s, token_start);
    }
    masks
}

/// Masks the bearer token starting at `start`, if there is one, and returns
/// where it ends. Scheme words written again from there
/// ([`past_repeated_schemes`]) may be the token itself (`Bearer bAsIc
/// status=401`), so they go with it: the token is read after them, and
/// masked from `start`.
fn mask_bearer_token(masks: &mut Vec<Mask>, s: &str, start: usize) -> usize {
    let token_start = past_repeated_schemes(s, start);
    // `Bearer jwt_secret="x"` holds no token but an assignment to a secret
    // field, left whole for the secret-assignment pass: masked here, its name
    // would go and its quoted value stay. Scheme words before it still go.
    if secret_assignment_starts(s, token_start) {
        let words_end = before_blanks(s.as_bytes(), start, token_start);
        if words_end > start {
            masks.push(Mask::new(start, words_end, "***"));
        }
        return token_start;
    }
    // A padded token that ends like one (`Bearer x-secret= ok`) goes with the
    // value after it, whichever is the secret.
    let end = bearer_token_end(s, token_start);
    let end = past_padded_assignments(s, token_start, end, bearer_token_end);
    if end > start {
        masks.push(Mask::new(start, end, "***"));
    }
    end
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
pub(crate) fn bearer_token_end(s: &str, start: usize) -> usize {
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

/// Masks the API keys in a URL's path and the secret parameter values in its
/// query and fragment, the `tail` of the URL that starts at byte `at` of the
/// text.
fn mask_url_tail(masks: &mut Vec<Mask>, tail: &str, at: usize) {
    let (before_fragment, fragment) = tail.split_at(tail.find('#').unwrap_or(tail.len()));
    let (path, query) =
        before_fragment.split_at(before_fragment.find('?').unwrap_or(before_fragment.len()));
    mask_url_path(masks, path, at, query.is_empty() && fragment.is_empty());
    if let Some(query) = query.strip_prefix('?') {
        mask_url_params(masks, query, at + path.len() + 1);
    }
    if let Some(fragment) = fragment.strip_prefix('#') {
        mask_url_params(masks, fragment, at + before_fragment.len() + 1);
    }
}

/// Masks the segment of a URL `path` (starting at byte `at` of the text)
/// after a secret prefix ([`SECRET_PATH_PREFIXES`]) whole, and the one after
/// a versioned prefix ([`VERSIONED_PATH_PREFIXES`]) whole when it is at least
/// [`MIN_PATH_API_KEY_LEN`] characters long. A segment is everything between
/// two `/`, punctuation included, except at the end of a URL that ends in its
/// path (`ends_url`): there the characters that close the text around the URL
/// ([`closes_text_around_url`]) end the last segment and stay after the mask.
fn mask_url_path(masks: &mut Vec<Mask>, path: &str, at: usize, ends_url: bool) {
    let mut previous = "";
    let mut segment_at = at;
    let last = path.split('/').count() - 1;
    for (index, segment) in path.split('/').enumerate() {
        if index > 0 {
            segment_at += 1;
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
            // The closing characters trimmed off the key, if any, stay.
            masks.push(Mask::new(segment_at, segment_at + key.len(), REDACTED));
        }
        segment_at += segment.len();
        previous = segment;
    }
}

/// A character that closes the text around a URL (`(https://h/x)`,
/// `https://h/x, next`) when it ends a URL that ends in its path. Inside a
/// path segment, or before `/`, `?` or `#`, it is part of the URL.
fn closes_text_around_url(c: char) -> bool {
    matches!(c, ')' | ']' | '}' | ',' | ';')
}

/// Masks the value of every secret parameter ([`SECRET_URL_PARAMS`]) among
/// `name=value` pairs joined by `&`, `params` starting at byte `at` of the
/// text.
fn mask_url_params(masks: &mut Vec<Mask>, params: &str, at: usize) {
    let mut pair_at = at;
    for (index, pair) in params.split('&').enumerate() {
        if index > 0 {
            pair_at += 1;
        }
        if let Some((name, value)) = pair.split_once('=')
            && !value.is_empty()
            && is_secret_url_param(name)
        {
            let value_at = pair_at + name.len() + 1;
            masks.push(Mask::new(value_at, value_at + value.len(), REDACTED));
        }
        pair_at += pair.len();
    }
}

/// Longest of [`SECRET_URL_PARAMS`], in bytes.
const LONGEST_SECRET_URL_PARAM: usize = {
    let mut longest = 0;
    let mut index = 0;
    while index < SECRET_URL_PARAMS.len() {
        if SECRET_URL_PARAMS[index].len() > longest {
            longest = SECRET_URL_PARAMS[index].len();
        }
        index += 1;
    }
    longest
};

/// Whether the URL parameter `name` is a secret one ([`SECRET_URL_PARAMS`])
/// as the server reads it, percent-decoded: `%61pi_key` and `api%5Fkey` are
/// `api_key`. A name longer than any of them with every byte written as an
/// escape (`%XX`) is none, and is not decoded.
fn is_secret_url_param(name: &str) -> bool {
    if name.len() > 3 * LONGEST_SECRET_URL_PARAM {
        return false;
    }
    let name = percent_decoded(name);
    SECRET_URL_PARAMS
        .iter()
        .any(|secret| name.eq_ignore_ascii_case(secret))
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

/// Masks every compact JSON Web Token in `s` with [`REDACTED_JWT`], in
/// order: `eyJ` and at least 8 base64url characters, a dot, the same again, a
/// dot and at least 8 base64url characters.
///
/// One pass, linear in the length of `s`: a token lies inside one maximal run
/// of base64url characters and dots, as three consecutive dot-separated
/// segments of it. Each run is split at its dots once, and each segment is
/// tried at most once as a header, with the two after it as payload and
/// signature, so no byte is scanned again for every `eyJ` before it.
fn jwt_masks(s: &str) -> Vec<Mask> {
    let mut masks = Vec::new();
    if !s.contains(JWT_PART_PREFIX) {
        return masks;
    }
    let bytes = s.as_bytes();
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
                    masks.push(Mask::new(token_start, signature.1, REDACTED_JWT));
                    first += 3;
                }
                None => first += 1,
            }
        }
    }
    masks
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
/// [`redact_credentials`](crate::taint::redact_credentials), escapes and
/// controls stripped first ([`clean_untrusted`]).
///
/// Only for what a log line shows: requests keep using the URL itself.
pub fn redact_endpoint_url(url: &str) -> String {
    let url = url.trim();
    let Some(scheme_end) = url.find("://") else {
        return clean_untrusted(url).into_owned();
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

    let mut path_masks = Vec::new();
    mask_url_path(&mut path_masks, path, 0, false);
    let mut out = String::with_capacity(authority_start + host.len() + path.len());
    out.push_str(&url[..authority_start]);
    out.push_str(host);
    out.push_str(&apply_masks(path, &path_masks));
    // What the host, the path or text around the URL may still hold: a JWT, a
    // bearer token, an assignment to a secret field (`/x;password=alpha`).
    clean_untrusted(&out).into_owned()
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

/// Untrusted text as a bounded copy keeps it: escapes and controls stripped,
/// credentials redacted ([`clean_untrusted`]), then cut to [`MAX_TEXT_BYTES`].
/// Cleaning comes first, so a cut never leaves half a credential unredacted.
pub fn clean_bounded(text: &str) -> String {
    truncate_text(&clean_untrusted(text), MAX_TEXT_BYTES)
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
/// starts a word and is followed by one or more ASCII spaces or tabs, a tab
/// written escaped among them ([`past_blanks`]), as `{:?}` writes one
/// (`"Bearer\t<token>"`). Returns the byte offsets in `s` of the word and of
/// the token after all of those blanks. In raw text such a `\t` may be two
/// bytes of the text's own (`\bearer\tmp`): read as a blank all the same,
/// it has what follows masked, never left.
fn find_bearer(s: &str, from: usize) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let needle = b"bearer";
    (from..bytes.len().saturating_sub(needle.len())).find_map(|start| {
        let word_end = start + needle.len();
        let is_word = bytes[start..word_end].eq_ignore_ascii_case(needle)
            && (start == 0 || !bytes[start - 1].is_ascii_alphanumeric());
        if !is_word {
            return None;
        }
        let token_start = past_blanks(bytes, word_end);
        (token_start > word_end).then_some((start, token_start))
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
        // Their `ESC` written out, as `{:?}`, JSON and shells write it.
        assert_eq!(clean(r"\u{1b}[31mred\u{1b}[0m text"), "red text");
        assert_eq!(clean(r"\u001b[31mred\u001B[0m text"), "red text");
        assert_eq!(clean(r"\x1b[31mred\x1b[0m text"), "red text");
        assert_eq!(clean(r"C:\x1b \u{1b} \n"), r"C:\x1b \u{1b} \n");
    }

    /// What is dropped joins the text around it and leaves nothing in its
    /// place: finding where a secret's name starts in what it joined is the
    /// credential rules' work ([`clean_untrusted`]), not this.
    #[test]
    fn dropped_text_leaves_nothing_behind() {
        assert_eq!(clean("pass\x1b[0mword=x"), "password=x");
        assert_eq!(clean("failed\x1b[0mpassword=x"), "failedpassword=x");
        assert_eq!(clean("failed\0jwt_secret: x"), "failedjwt_secret: x");
        assert_eq!(clean("failed\x1b[0m password=x"), "failed password=x");
        assert_eq!(clean("{\x1b[0mpassword=x"), "{password=x");
        assert_eq!(clean("password=abc\x01my_secret"), "password=abcmy_secret");
        assert_eq!(clean("password=abc\x01secret="), "password=abcsecret=");
        assert_eq!(clean("failed\x07password\x1b[0m=x"), "failedpassword=x");
        // A URL's user part stays one word.
        assert_eq!(clean("https://a\x1b[0msecret@h"), "https://asecret@h");
        assert_eq!(
            clean("https://user:pass\x01token=x@host"),
            "https://user:passtoken=x@host"
        );
        // An escape takes its whole final character, as a terminal does, even
        // one a word starts with.
        assert_eq!(clean("\x1b[31;password=x"), "assword=x");
        assert_eq!(clean("\x1bpassword=x"), "assword=x");
    }

    /// Every place something was dropped is reported where it lands in the
    /// cleaned text, with the name characters
    /// the escape sequences dropped there took; none for what came before a
    /// line break, whose space ends the word before it on its own.
    #[test]
    fn cuts_are_reported_where_they_land() {
        let read = |text| {
            let sanitized = sanitize_with_cuts(text);
            let cuts = sanitized.cuts.into_iter().map(|cut| (cut.at, cut.taken));
            (sanitized.text.into_owned(), cuts.collect::<Vec<_>>())
        };
        for (raw, text, cuts) in [
            (
                "failed\x07pass\x1b[0mword=x",
                "failedpassword=x",
                &[(6, ""), (10, "0m")][..],
            ),
            // A control after an escape keeps what the escape took: what it
            // cut off still comes right before the kept text.
            ("\x1b[31;p\x07assword=x", "assword=x", &[(0, "31p")]),
            // Another escape after it does too.
            ("\x1b[p\x1b[0massword=x", "assword=x", &[(0, "p0m")]),
            ("pass\x1b[word=x", "passord=x", &[(4, "w")]),
            (
                "x\\u{1b}[1mé\x1bqy\u{9b}2Jz\x1b]0;t\x07w",
                "xéyzw",
                &[(1, "1m"), (3, "q"), (4, "2J"), (5, "")],
            ),
            ("a\x07\nb", "a b", &[]),
            // At the end, where no character follows, it is too.
            ("passwor\x1b[d", "passwor", &[(7, "d")]),
            ("a\n\x07", "a ", &[(2, "")]),
            // Dropped after a line break, it is reported after the space that
            // break became.
            (
                "a\x1b[b\t\x7f\x1b[31;auth_token",
                "a uth_token",
                &[(2, "31a")],
            ),
            ("plain text", "plain text", &[]),
        ] {
            let cuts: Vec<_> = cuts
                .iter()
                .map(|&(at, taken)| (at, taken.to_owned()))
                .collect();
            assert_eq!(read(raw), (text.to_owned(), cuts), "{raw:?}");
        }
        // Nothing to clean: borrowed.
        assert!(matches!(
            sanitize_with_cuts("plain text").text,
            Cow::Borrowed("plain text")
        ));
    }

    /// Masks over text as it came land on what is left of what they cover,
    /// line breaks collapsed and multi-byte characters included, and one over
    /// dropped bytes alone goes.
    #[test]
    fn masks_follow_the_text_stripping_leaves() {
        let raw = "a\x1b[0mb\r\n\x07\tcé\x1b]0;t\x07d\n";
        let sanitized = sanitize_with_cuts(raw);
        assert_eq!(sanitized.text, "ab céd ");
        let offsets: Vec<usize> = raw.char_indices().map(|(at, _)| at).collect();
        let covered = |range: std::ops::Range<usize>| {
            let mask = Mask::new(range.start, range.end, "#");
            let masks = sanitized.masks_over_cleaned(vec![mask]);
            apply_masks(&sanitized.text, &masks).into_owned()
        };
        // One character at a time: the first blank of a run is its space.
        let seen: Vec<String> = offsets
            .iter()
            .map(|&at| covered(at..at + raw[at..].chars().next().map_or(0, char::len_utf8)))
            .collect();
        let whole = "ab céd ";
        let mut expected = vec!["#b céd "];
        expected.extend([whole; 4]);
        expected.extend([
            "a# céd ", "ab#céd ", whole, whole, whole, "ab #éd ", "ab c#d ",
        ]);
        expected.extend([whole; 6]);
        expected.extend(["ab cé# ", "ab céd#"]);
        assert_eq!(seen, expected);
        assert_eq!(covered(0..raw.len()), "#");
        assert_eq!(covered(0..6), "# céd ");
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

    /// A bearer word that ends a URL's path, which the URL takes in when the
    /// two are read in turn, still has the token after it masked, as the full
    /// cleaner masks it: what the token is changes nothing in the output.
    #[test]
    fn a_bearer_word_ending_a_url_path_still_has_its_token_masked() {
        let first = redact_url_credentials("https://host/path-Bearer secretA");
        let second = redact_url_credentials("https://host/path-Bearer secretB");
        assert_eq!(first, second);
        assert_eq!(first, "https://host/path-Bearer ***");
        for (token, redacted) in [("secretA", &first), ("secretB", &second)] {
            assert!(!redacted.contains(token), "{redacted}");
            let text = format!("https://host/path-Bearer {token}");
            assert_eq!(*redacted, crate::taint::redact_credentials(&text), "{text}");
        }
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
        // Scheme words written again, each passed over once and masked with
        // the token after the last, or with the last as the token when none
        // follows it.
        let schemes = "Bearer ".repeat(200_000);
        assert_eq!(redact_url_credentials(&format!("{schemes}x")), "Bearer ***");
        assert_eq!(redact_url_credentials(&schemes), "Bearer *** ");
        let schemes = "Bearer Token ".repeat(100_000);
        assert_eq!(redact_url_credentials(&format!("{schemes}x")), "Bearer ***");
        // The same with escaped tabs between them (`\t`, as `{:?}` writes
        // one), which a token runs on through.
        let schemes = r"Bearer\t".repeat(25_000);
        assert_eq!(
            redact_url_credentials(&format!("{schemes}x")),
            r"Bearer\t***"
        );
        assert_eq!(redact_url_credentials(&schemes), r"Bearer\t***");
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

    /// A secret parameter's value is masked to where the parameter ends
    /// (the next `&`, the `#` that ends the query, or the end of the URL),
    /// a URL it holds included, and the parameters after such a URL are
    /// still the outer URL's own.
    #[test]
    fn a_secret_parameter_holding_a_url_is_masked_whole() {
        for (text, masked) in [
            (
                "https://h/cb?token=https://service.example/opaque",
                "https://h/cb?token=[REDACTED]",
            ),
            (
                "https://h/cb?token=https://service.example/opaque&x=1",
                "https://h/cb?token=[REDACTED]&x=1",
            ),
            (
                "https://h/cb?token=https://service.example/opaque#frag",
                "https://h/cb?token=[REDACTED]#frag",
            ),
            (
                "https://h/cb#access_token=https://service.example/opaque#more",
                "https://h/cb#access_token=[REDACTED]",
            ),
            (
                "https://h/cb?a=1&token=https://u:p@service.example/opaque?x=1",
                "https://h/cb?a=1&token=[REDACTED]",
            ),
            (
                "https://a/?token=https://b/?token=https://c/opaque",
                "https://a/?token=[REDACTED]",
            ),
            (
                "go https://h/cb?token=https://service.example/opaque now",
                "go https://h/cb?token=[REDACTED] now",
            ),
            (
                "https://h/?next=https://inner.example/x&token=outer-secret",
                "https://h/?next=https://inner.example/x&token=[REDACTED]",
            ),
            (
                "https://h/?next=https://inner.example/x#token=outer-secret",
                "https://h/?next=https://inner.example/x#token=[REDACTED]",
            ),
        ] {
            assert_eq!(redact_url_credentials(text), masked, "{text}");
            let quarantined = crate::taint::quarantine_untrusted(text, 200);
            assert_eq!(quarantined.preview, masked, "{text}");
        }
    }

    /// A URL inside a parameter that is no secret keeps its own credentials
    /// masked and the rest of it readable: the outer URL masks nothing of it,
    /// in its query or in its path.
    #[test]
    fn a_url_inside_a_parameter_that_is_no_secret_keeps_its_own_rules() {
        for (text, masked) in [
            (
                "https://h/?next=https://user:pass@host/path",
                "https://h/?next=https://***@host/path",
            ),
            (
                "https://h/?next=https://user:pass@host/v2/key",
                "https://h/?next=https://***@host/v2/key",
            ),
            (
                "https://h/?next=https://host/cb?token=inner-secret&x=1",
                "https://h/?next=https://host/cb?token=[REDACTED]&x=1",
            ),
            (
                "https://h/?next=https://host/token/x",
                "https://h/?next=https://host/token/[REDACTED]",
            ),
        ] {
            assert_eq!(redact_url_credentials(text), masked, "{text}");
        }
        for kept in [
            "https://h/token/https://host/x",
            "https://h/v2/https://host/0123456789abcdef0123",
            "https://h/?next=https://host/a&b=https://other/c",
        ] {
            assert!(
                matches!(redact_url_credentials(kept), Cow::Borrowed(_)),
                "{kept}: {}",
                redact_url_credentials(kept)
            );
        }
    }

    /// An authority with no `/`, `?` or `#` before the next URL
    /// (`https://one&more=https://...`) ends where that URL's scheme starts,
    /// so the next URL is read on its own and its credentials are masked,
    /// inside an outer URL's query or not.
    #[test]
    fn an_authority_ends_where_the_next_url_s_scheme_starts() {
        for (text, masked) in [
            (
                "https://outer/?next=https://one&more=https://alice:sample@two/path",
                "https://outer/?next=https://one&more=https://***@two/path",
            ),
            (
                "https://one&more=https://alice:sample@two/path",
                "https://one&more=https://***@two/path",
            ),
            (
                "https://bob:other@one&more=https://alice:sample@two/path",
                "https://***@one&more=https://***@two/path",
            ),
            (
                "go https://one&a=https://bob:other@two&b=https://alice:sample@three now",
                "go https://one&a=https://***@two&b=https://***@three now",
            ),
            (
                "https://one&more=://alice:sample@two",
                "https://one&more=://***@two",
            ),
        ] {
            assert_eq!(redact_url_credentials(text), masked, "{text}");
            let quarantined = crate::taint::quarantine_untrusted(text, 200);
            assert_eq!(quarantined.preview, masked, "{text}");
        }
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
        // Each URL's authority ends where the next URL's scheme `a` starts,
        // so it is empty, and nothing here is a credential.
        assert!(matches!(redact_timed(&urls), Cow::Borrowed(_)));
        // Authorities that run on into the next URL's scheme, each read once:
        // every one's credentials are masked.
        let cut_authorities = "a://b&c=".repeat(20_000);
        assert!(matches!(redact_timed(&cut_authorities), Cow::Borrowed(_)));
        let cut_credentials = "a://u:p@b&c=".repeat(20_000);
        assert_eq!(
            redact_timed(&cut_credentials),
            "a://***@b&c=".repeat(20_000)
        );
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
        // Each URL's query or fragment cut short by the next URL's scheme
        // runs on to the end of the text, past every URL after it: the
        // parameters there are read once, not again for every URL before
        // them.
        let secrets = "a://?token=".repeat(20_000);
        assert_eq!(redact_timed(&secrets), "a://?token=[REDACTED]");
        let after_hashes = "a://?x=a://#token=".repeat(10_000);
        assert_eq!(redact_timed(&after_hashes), "a://?x=a://#token=[REDACTED]");
        let fragments = format!("{}token=x", "a://?x=1&y#".repeat(20_000));
        assert_eq!(
            redact_timed(&fragments),
            format!("{}token=[REDACTED]", "a://?x=1&y#".repeat(20_000))
        );
        let queries = "a://?x=&token=".repeat(20_000);
        assert_eq!(
            redact_timed(&queries),
            format!("a://?x={}&token=", "&token=[REDACTED]".repeat(19_999))
        );
        let names = format!("{}=x", "a://?#".repeat(20_000));
        assert!(matches!(redact_timed(&names), Cow::Borrowed(_)));
        // Every fragment's first parameter is named by all that runs on to
        // the one `=`, and is judged without reading all of it.
        let long_names = format!("{}=x", "a://?a://#".repeat(10_000));
        assert!(matches!(redact_timed(&long_names), Cow::Borrowed(_)));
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
