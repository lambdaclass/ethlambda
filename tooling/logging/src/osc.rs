//! Passive terminal chrome: the window title (`OSC 2`), the tab's native
//! progress bar (`OSC 9;4`) and clickable links (`OSC 8`).
//!
//! None of these sequences prints text, moves the cursor or switches screens:
//! a terminal that understands one updates its chrome, and one that does not
//! drops it. Even so they are only written to a pretty console on a terminal;
//! the compact, logfmt and JSON layouts and the log files never carry them,
//! whatever `--log.osc` and `--log.hyperlinks` say.
//!
//! Every sequence ends with ST (`ESC \`), which more terminals accept than BEL.
//! Text placed inside a sequence goes through the same cleaning as log lines,
//! so a value can never end the sequence early and smuggle in another one.

use std::{
    borrow::Cow,
    fmt::Write as _,
    io::{self, Write},
    path::Path,
    sync::{Mutex, PoisonError},
};

use crate::{
    config::{LogFormat, OscMode},
    sanitize::sanitize,
    taint::redact_credentials,
};

/// String terminator.
const ST: &str = "\x1b\\";
/// Longest window title written, in characters.
pub const MAX_TITLE_CHARS: usize = 120;
/// URL schemes a link may use.
const LINK_SCHEMES: [&str; 5] = ["http", "https", "ws", "wss", "file"];

/// Which sequences the console may carry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OscCapabilities {
    /// Window title (`OSC 2`).
    pub title: bool,
    /// Native progress bar (`OSC 9;4`).
    pub progress: bool,
    /// Links to web addresses (`OSC 8`).
    pub hyperlinks: bool,
    /// Links to local files (`OSC 8` with `file://`), never over SSH: the
    /// terminal would open the path on the wrong machine.
    pub local_file_links: bool,
}

impl OscCapabilities {
    /// Decides what the console may carry from `--log.osc` (title and progress
    /// bar), `--log.hyperlinks`, the console's resolved layout, whether it is a
    /// terminal, and the environment.
    ///
    /// Only a pretty console on a terminal gets anything, `always` included.
    /// `auto` also stays off under `TERM=dumb` or a non-empty `NO_COLOR`, and:
    /// - the title and progress bar stay off over SSH and inside tmux or screen,
    ///   which would apply them to the wrong window or garble them;
    /// - the progress bar is only written to terminals known to support it
    ///   (older terminals read `OSC 9` as a desktop notification);
    /// - links stay off inside tmux or screen and in Apple Terminal.
    pub fn detect(
        osc: OscMode,
        hyperlinks: OscMode,
        format: LogFormat,
        is_terminal: bool,
        env: impl Fn(&str) -> Option<String>,
    ) -> Self {
        if format != LogFormat::Pretty || !is_terminal {
            return Self::default();
        }
        let is_set = |name: &str| env(name).is_some_and(|value| !value.is_empty());
        let plain_terminal = env("TERM").is_some_and(|term| term == "dumb") || is_set("NO_COLOR");
        let in_ssh = ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"]
            .into_iter()
            .any(is_set);
        let in_multiplexer = ["TMUX", "STY"].into_iter().any(is_set);
        let local_window = !plain_terminal && !in_ssh && !in_multiplexer;

        let (title, progress) = match osc {
            OscMode::Never => (false, false),
            OscMode::Always => (true, true),
            OscMode::Auto => (local_window, local_window && supports_osc_9_4(&env)),
        };
        let hyperlinks = match hyperlinks {
            OscMode::Never => false,
            OscMode::Always => true,
            OscMode::Auto => !plain_terminal && !in_multiplexer && !is_apple_terminal(&env),
        };
        Self {
            title,
            progress,
            hyperlinks,
            local_file_links: hyperlinks && !in_ssh,
        }
    }
}

/// Whether the terminal draws `OSC 9;4` as a progress bar. Only terminals known
/// to do so qualify: iTerm2 before 3.6.6 shows `OSC 9` as a notification, and
/// kitty, Alacritty and Apple Terminal ignore or misread it.
fn supports_osc_9_4(env: &impl Fn(&str) -> Option<String>) -> bool {
    let is_set = |name: &str| env(name).is_some_and(|value| !value.is_empty());
    let term = env("TERM").unwrap_or_default();
    // These may inherit `VTE_VERSION` or `WT_SESSION` from the terminal that
    // launched them.
    if term == "xterm-kitty"
        || term == "alacritty"
        || is_set("KITTY_WINDOW_ID")
        || is_set("ALACRITTY_WINDOW_ID")
    {
        return false;
    }
    match env("TERM_PROGRAM").unwrap_or_default().as_str() {
        "ghostty" | "WezTerm" => true,
        "iTerm.app" => env("TERM_PROGRAM_VERSION")
            .and_then(|version| major_minor_patch(&version))
            .is_some_and(|version| version >= (3, 6, 6)),
        // Windows Terminal and VTE 0.79+ (GNOME Terminal, Ptyxis, ...) set no
        // `TERM_PROGRAM`.
        "" => {
            is_set("WT_SESSION")
                || env("VTE_VERSION")
                    .and_then(|version| version.trim().parse::<u32>().ok())
                    .is_some_and(|version| version >= 7_900)
        }
        _ => false,
    }
}

fn is_apple_terminal(env: &impl Fn(&str) -> Option<String>) -> bool {
    env("TERM_PROGRAM").is_some_and(|program| program == "Apple_Terminal")
}

/// `(3, 6, 6)` from `3.6.6` or `3.6.6beta1`; a missing minor or patch version
/// is 0.
fn major_minor_patch(version: &str) -> Option<(u32, u32, u32)> {
    fn leading_number(part: &str) -> Option<u32> {
        let end = part
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(part.len());
        part[..end].parse().ok()
    }
    let mut parts = version.trim().split('.');
    let major = leading_number(parts.next()?)?;
    let minor = parts.next().and_then(leading_number).unwrap_or(0);
    let patch = parts.next().and_then(leading_number).unwrap_or(0);
    Some((major, minor, patch))
}

/// Sets the window title to `title`, cleaned like a log value (credentials
/// masked, escapes and controls removed) and cut to [`MAX_TITLE_CHARS`].
pub fn format_osc2_title(title: &str) -> String {
    let clean = sanitize(&redact_credentials(title)).into_owned();
    let clean: String = clean.trim().chars().take(MAX_TITLE_CHARS).collect();
    format!("\x1b]2;{clean}{ST}")
}

/// Sets an empty window title, so the shell or terminal shows its own again.
pub fn format_osc2_clear() -> &'static str {
    "\x1b]2;\x1b\\"
}

/// State of the tab's progress bar. Values are percentages, capped at 100.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OscProgress {
    /// No bar.
    Clear,
    Normal(u8),
    /// Red bar.
    Error(u8),
    /// A busy bar with no percentage.
    Indeterminate,
    /// Yellow bar.
    Warning(u8),
}

impl OscProgress {
    /// A whole percentage from `pct`: rounded, clamped to 0..=100, and 0 for NaN.
    pub fn percent(pct: f64) -> u8 {
        // `as` saturates and maps NaN to 0.
        pct.round().clamp(0.0, 100.0) as u8
    }

    fn state_and_value(self) -> (u8, u8) {
        match self {
            OscProgress::Clear => (0, 0),
            OscProgress::Normal(pct) => (1, pct.min(100)),
            OscProgress::Error(pct) => (2, pct.min(100)),
            OscProgress::Indeterminate => (3, 0),
            OscProgress::Warning(pct) => (4, pct.min(100)),
        }
    }
}

/// `OSC 9;4;<state>;<value>`, the ConEmu progress sequence.
pub fn format_osc9_4(progress: OscProgress) -> String {
    let (state, value) = progress.state_and_value();
    format!("\x1b]9;4;{state};{value}{ST}")
}

/// `label` as a link to `url`. The label is cleaned like a log value
/// (credentials masked, escapes and controls removed). When the URL is not
/// safe to embed, the plain cleaned label is returned instead: it must be
/// printable ASCII without spaces or backslashes, use an http, https, ws, wss
/// or file scheme, and carry no credentials (the target is invisible, but it
/// still lands in scrollback captures and terminal recordings). A web URL
/// also needs a host.
pub fn format_osc8_link(url: &str, label: &str) -> String {
    let label = sanitize(&redact_credentials(label)).into_owned();
    if label.is_empty() || !is_linkable(url) {
        return label;
    }
    format!("\x1b]8;;{url}{ST}{label}\x1b]8;;{ST}")
}

/// [`format_osc8_link`] within what `caps` allows: no link at all without
/// `hyperlinks`, and no `file://` link without `local_file_links` (over SSH
/// the terminal would open the path on the wrong machine). Either way the
/// cleaned label is returned unlinked.
pub fn format_osc8_link_with_caps(caps: OscCapabilities, url: &str, label: &str) -> String {
    let is_file = url
        .split_once("://")
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("file"));
    if !caps.hyperlinks || (is_file && !caps.local_file_links) {
        return sanitize(&redact_credentials(label)).into_owned();
    }
    format_osc8_link(url, label)
}

fn is_linkable(url: &str) -> bool {
    // A backslash is a path separator to some URL parsers and part of the
    // authority to others; refusing it keeps every reading of the host equal.
    if !url
        .bytes()
        .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b'\\')
    {
        return false;
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    let Some(allowed) = LINK_SCHEMES
        .iter()
        .find(|allowed| allowed.eq_ignore_ascii_case(scheme))
    else {
        return false;
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    // Userinfo (`user@`, `user:pass@`) is never embedded. A web URL needs a
    // non-empty host (rejecting empty and port-only authorities like `:8545`);
    // a file URL may leave the host empty (`file:///path`).
    let authority_ok =
        !authority.contains('@') && (*allowed == "file" || has_non_empty_host(authority));
    !rest.is_empty() && authority_ok && matches!(redact_credentials(url), Cow::Borrowed(_))
}

fn has_non_empty_host(authority: &str) -> bool {
    if let Some(rest) = authority.strip_prefix('[') {
        rest.split_once(']')
            .is_some_and(|(host, _)| !host.is_empty())
    } else {
        let host = authority.split_once(':').map_or(authority, |(h, _)| h);
        !host.is_empty()
    }
}

/// `file:///abs/path` for `path`, made absolute against the current directory
/// without touching the file system (the path need not exist, and symlinks are
/// kept as the user wrote them). Every byte other than unreserved characters
/// and `/` is percent-encoded. `None` for the in-memory datadir (`memory`) and
/// for paths that are not UTF-8.
pub fn file_url_from_path(path: &Path) -> Option<String> {
    if path.as_os_str().is_empty() || path.ends_with("memory") {
        return None;
    }
    let absolute = std::path::absolute(path).ok()?;
    let text = absolute.to_str()?;
    let mut url = String::from("file://");
    if !text.starts_with('/') {
        url.push('/');
    }
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'.' | b'_' | b'~') {
            url.push(char::from(byte));
        } else {
            let _ = write!(url, "%{byte:02X}");
        }
    }
    Some(url)
}

/// The beaconcha.in page of a beacon slot, for the public networks it covers,
/// named as `ethlambda beacon --network` names its built-in networks. Any
/// other network (a devnet directory, a lean devnet) gets no link.
pub fn explorer_slot_url(network: &str, slot: u64) -> Option<String> {
    let host = match network {
        "mainnet" => "beaconcha.in",
        "sepolia" => "sepolia.beaconcha.in",
        "hoodi" => "hoodi.beaconcha.in",
        _ => return None,
    };
    Some(format!("https://{host}/slot/{slot}"))
}

/// What this process has put in the terminal's chrome. Writes go to whichever
/// writer the caller passes; the process-wide instance writes to stdout.
#[derive(Debug, Default)]
pub struct TerminalChrome {
    /// The last title sequence written, to skip repeats.
    title: Option<String>,
    /// A progress bar other than `Clear` is showing.
    progress_active: bool,
    /// An `Error` bar was written: the node is going down, so later progress
    /// other than another `Error` (a sync or vitals tick still in flight) is
    /// ignored until `close` clears the bar.
    fatal_latched: bool,
    /// The chrome was cleared at exit; nothing is written after that.
    closed: bool,
}

impl TerminalChrome {
    pub const fn new() -> Self {
        Self {
            title: None,
            progress_active: false,
            fatal_latched: false,
            closed: false,
        }
    }

    /// Sets the window title, unless it is already showing.
    pub fn set_title(
        &mut self,
        caps: OscCapabilities,
        title: &str,
        out: &mut impl Write,
    ) -> io::Result<()> {
        if self.closed || !caps.title {
            return Ok(());
        }
        let sequence = format_osc2_title(title);
        if self.title.as_deref() == Some(sequence.as_str()) {
            return Ok(());
        }
        out.write_all(sequence.as_bytes())?;
        out.flush()?;
        self.title = Some(sequence);
        Ok(())
    }

    /// Sets the progress bar. An active bar is written on every call, which
    /// keeps it alive in terminals that drop a bar not refreshed for a while
    /// (Ghostty: about 15 seconds). `Clear` is only written over an active bar.
    /// Once an `Error` bar is written, only another `Error` replaces it; the
    /// bar stays red until `close`.
    pub fn set_progress(
        &mut self,
        caps: OscCapabilities,
        progress: OscProgress,
        out: &mut impl Write,
    ) -> io::Result<()> {
        if self.closed || !caps.progress {
            return Ok(());
        }
        let is_error = matches!(progress, OscProgress::Error(_));
        if self.fatal_latched && !is_error {
            return Ok(());
        }
        let clear = progress == OscProgress::Clear;
        if clear && !self.progress_active {
            return Ok(());
        }
        out.write_all(format_osc9_4(progress).as_bytes())?;
        out.flush()?;
        self.progress_active = !clear;
        self.fatal_latched |= is_error;
        Ok(())
    }

    /// Clears the progress bar and the title, if this process set them, and
    /// ignores every later change.
    pub fn close(&mut self, out: &mut impl Write) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        if self.progress_active {
            self.progress_active = false;
            out.write_all(format_osc9_4(OscProgress::Clear).as_bytes())?;
        }
        if self.title.take().is_some() {
            out.write_all(format_osc2_clear().as_bytes())?;
        }
        out.flush()
    }
}

/// The chrome of the installed console. Taken before the stdout lock, and
/// nothing logs while holding it.
static CHROME: Mutex<TerminalChrome> = Mutex::new(TerminalChrome::new());

fn with_stdout_chrome(change: impl FnOnce(&mut TerminalChrome, &mut io::StdoutLock<'_>)) {
    let mut chrome = CHROME.lock().unwrap_or_else(PoisonError::into_inner);
    let mut stdout = io::stdout().lock();
    change(&mut chrome, &mut stdout);
}

/// Sets the terminal's window title, when the installed console may carry it.
/// Repeating the current title writes nothing.
pub fn set_terminal_title(title: &str) {
    let caps = crate::active_osc_capabilities();
    if caps.title {
        with_stdout_chrome(|chrome, stdout| {
            let _ = chrome.set_title(caps, title, stdout);
        });
    }
}

/// Sets the terminal's progress bar, when the installed console may carry it.
/// `Clear` writes nothing unless a bar is showing.
pub fn set_terminal_progress(progress: OscProgress) {
    let caps = crate::active_osc_capabilities();
    if caps.progress {
        with_stdout_chrome(|chrome, stdout| {
            let _ = chrome.set_progress(caps, progress, stdout);
        });
    }
}

/// Clears the title and progress bar this process set and ignores later
/// changes. The guards returned by `init_tracing` call it when dropped, so
/// the terminal never keeps a stale title or a stuck bar after the node exits.
pub fn clear_terminal_chrome() {
    with_stdout_chrome(|chrome, stdout| {
        let _ = chrome.close(stdout);
    });
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        move |name| map.get(name).cloned()
    }

    fn auto(pairs: &[(&str, &str)]) -> OscCapabilities {
        OscCapabilities::detect(
            OscMode::Auto,
            OscMode::Auto,
            LogFormat::Pretty,
            true,
            env(pairs),
        )
    }

    const ALL: OscCapabilities = OscCapabilities {
        title: true,
        progress: true,
        hyperlinks: true,
        local_file_links: true,
    };
    const LINKS_ONLY: OscCapabilities = OscCapabilities {
        title: true,
        progress: false,
        hyperlinks: true,
        local_file_links: true,
    };
    const NONE: OscCapabilities = OscCapabilities {
        title: false,
        progress: false,
        hyperlinks: false,
        local_file_links: false,
    };

    #[test]
    fn terminals_known_to_draw_a_progress_bar_get_one() {
        assert_eq!(auto(&[("TERM_PROGRAM", "ghostty")]), ALL);
        assert_eq!(auto(&[("TERM_PROGRAM", "WezTerm")]), ALL);
        assert_eq!(auto(&[("WT_SESSION", "8d7f-uuid")]), ALL);
        for version in ["3.6.6", "3.6.6beta1", "3.6.10", "3.7.0", "3.10", "4"] {
            assert_eq!(
                auto(&[
                    ("TERM_PROGRAM", "iTerm.app"),
                    ("TERM_PROGRAM_VERSION", version)
                ]),
                ALL,
                "{version}"
            );
        }
        assert_eq!(auto(&[("VTE_VERSION", "7900")]), ALL);
        assert_eq!(auto(&[("VTE_VERSION", "8002")]), ALL);
    }

    #[test]
    fn other_terminals_get_no_progress_bar() {
        // iTerm2 before 3.6.6 shows `OSC 9` as a desktop notification.
        for version in [
            "3.5.14",
            "3.6",
            "3.6.0",
            "3.6.0beta1",
            "3.6.5",
            "3.6.5beta2",
        ] {
            assert_eq!(
                auto(&[
                    ("TERM_PROGRAM", "iTerm.app"),
                    ("TERM_PROGRAM_VERSION", version)
                ]),
                LINKS_ONLY,
                "{version}"
            );
        }
        assert_eq!(auto(&[("TERM_PROGRAM", "iTerm.app")]), LINKS_ONLY);
        assert_eq!(auto(&[("VTE_VERSION", "7899")]), LINKS_ONLY);
        assert_eq!(auto(&[("VTE_VERSION", "not a number")]), LINKS_ONLY);
        assert_eq!(
            auto(&[("TERM", "xterm-kitty"), ("KITTY_WINDOW_ID", "1")]),
            LINKS_ONLY
        );
        // A kitty or Alacritty window opened from GNOME Terminal inherits its
        // `VTE_VERSION`.
        assert_eq!(
            auto(&[("KITTY_WINDOW_ID", "1"), ("VTE_VERSION", "8002")]),
            LINKS_ONLY
        );
        assert_eq!(
            auto(&[("TERM", "alacritty"), ("VTE_VERSION", "8002")]),
            LINKS_ONLY
        );
        assert_eq!(auto(&[("TERM_PROGRAM", "vscode")]), LINKS_ONLY);
        assert_eq!(auto(&[]), LINKS_ONLY);
    }

    #[test]
    fn apple_terminal_gets_a_title_but_no_links_or_bar() {
        assert_eq!(
            auto(&[("TERM_PROGRAM", "Apple_Terminal")]),
            OscCapabilities {
                title: true,
                ..NONE
            }
        );
    }

    #[test]
    fn multiplexers_get_nothing_in_auto() {
        for multiplexer in ["TMUX", "STY"] {
            assert_eq!(
                auto(&[
                    ("TERM_PROGRAM", "ghostty"),
                    (multiplexer, "/tmp/tmux-501/default")
                ]),
                NONE,
                "{multiplexer}"
            );
        }
    }

    #[test]
    fn ssh_keeps_web_links_only() {
        for variable in ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"] {
            assert_eq!(
                auto(&[("TERM_PROGRAM", "ghostty"), (variable, "10.0.0.2 50000 22")]),
                OscCapabilities {
                    hyperlinks: true,
                    ..NONE
                },
                "{variable}"
            );
        }
        // Set but empty is not set.
        assert_eq!(auto(&[("TERM_PROGRAM", "ghostty"), ("SSH_TTY", "")]), ALL);
    }

    #[test]
    fn no_color_and_dumb_terminals_get_nothing_in_auto() {
        assert_eq!(
            auto(&[("TERM_PROGRAM", "ghostty"), ("NO_COLOR", "1")]),
            NONE
        );
        assert_eq!(auto(&[("TERM_PROGRAM", "ghostty"), ("TERM", "dumb")]), NONE);
        assert_eq!(auto(&[("TERM_PROGRAM", "ghostty"), ("NO_COLOR", "")]), ALL);
    }

    #[test]
    fn always_and_never_override_the_environment() {
        let hostile = env(&[
            ("TERM", "dumb"),
            ("NO_COLOR", "1"),
            ("TMUX", "/tmp/tmux"),
            ("TERM_PROGRAM", "Apple_Terminal"),
        ]);
        let always = OscCapabilities::detect(
            OscMode::Always,
            OscMode::Always,
            LogFormat::Pretty,
            true,
            &hostile,
        );
        assert_eq!(always, ALL);
        let ghostty = env(&[("TERM_PROGRAM", "ghostty")]);
        let never = OscCapabilities::detect(
            OscMode::Never,
            OscMode::Never,
            LogFormat::Pretty,
            true,
            &ghostty,
        );
        assert_eq!(never, NONE);
        // Each flag governs its own sequences.
        let links_only = OscCapabilities::detect(
            OscMode::Never,
            OscMode::Always,
            LogFormat::Pretty,
            true,
            &ghostty,
        );
        assert_eq!(
            links_only,
            OscCapabilities {
                hyperlinks: true,
                local_file_links: true,
                ..NONE
            }
        );
        // `always` still keeps file links local.
        let ssh = env(&[("SSH_CONNECTION", "10.0.0.2 50000 22")]);
        let always_over_ssh = OscCapabilities::detect(
            OscMode::Always,
            OscMode::Always,
            LogFormat::Pretty,
            true,
            &ssh,
        );
        assert_eq!(
            always_over_ssh,
            OscCapabilities {
                local_file_links: false,
                ..ALL
            }
        );
    }

    #[test]
    fn machine_layouts_and_pipes_never_get_sequences() {
        let ghostty = env(&[("TERM_PROGRAM", "ghostty")]);
        for format in [
            LogFormat::Compact,
            LogFormat::Logfmt,
            LogFormat::Json,
            LogFormat::Auto,
        ] {
            for is_terminal in [true, false] {
                let caps = OscCapabilities::detect(
                    OscMode::Always,
                    OscMode::Always,
                    format,
                    is_terminal,
                    &ghostty,
                );
                assert_eq!(caps, NONE, "{format} terminal={is_terminal}");
            }
        }
        let piped = OscCapabilities::detect(
            OscMode::Always,
            OscMode::Always,
            LogFormat::Pretty,
            false,
            &ghostty,
        );
        assert_eq!(piped, NONE);
    }

    #[test]
    fn version_parsing_is_lenient_about_suffixes() {
        assert_eq!(major_minor_patch("3.6.6"), Some((3, 6, 6)));
        assert_eq!(major_minor_patch("3.6.6beta1"), Some((3, 6, 6)));
        assert_eq!(major_minor_patch("3.10"), Some((3, 10, 0)));
        assert_eq!(major_minor_patch("4"), Some((4, 0, 0)));
        assert_eq!(major_minor_patch(" 3.5.14 "), Some((3, 5, 14)));
        assert_eq!(major_minor_patch("beta"), None);
        assert_eq!(major_minor_patch(""), None);
    }

    #[test]
    fn titles_cannot_break_out_of_their_sequence() {
        let title = format_osc2_title("ethlambda\x1b\\\x1b]0;pwned\x07 · #1\ninjected\u{9c}");
        assert_eq!(title, "\x1b]2;ethlambda · #1 injected\x1b\\");
        // One sequence: a single introducer and a single terminator.
        assert_eq!(title.matches('\x1b').count(), 2);
        assert!(!title.contains('\x07') && !title.contains('\n'));

        let long = format_osc2_title(&"é".repeat(500));
        assert_eq!(
            long,
            format!("\x1b]2;{}\x1b\\", "é".repeat(MAX_TITLE_CHARS))
        );
        assert_eq!(
            format_osc2_title("rpc https://user:pass@host"),
            "\x1b]2;rpc https://***@host\x1b\\"
        );
        assert_eq!(format_osc2_clear(), "\x1b]2;\x1b\\");
    }

    #[test]
    fn progress_sequences() {
        assert_eq!(format_osc9_4(OscProgress::Clear), "\x1b]9;4;0;0\x1b\\");
        assert_eq!(
            format_osc9_4(OscProgress::Normal(42)),
            "\x1b]9;4;1;42\x1b\\"
        );
        assert_eq!(
            format_osc9_4(OscProgress::Normal(250)),
            "\x1b]9;4;1;100\x1b\\"
        );
        assert_eq!(
            format_osc9_4(OscProgress::Error(100)),
            "\x1b]9;4;2;100\x1b\\"
        );
        assert_eq!(
            format_osc9_4(OscProgress::Indeterminate),
            "\x1b]9;4;3;0\x1b\\"
        );
        assert_eq!(format_osc9_4(OscProgress::Warning(7)), "\x1b]9;4;4;7\x1b\\");
        assert_eq!(OscProgress::percent(45.5), 46);
        assert_eq!(OscProgress::percent(-3.0), 0);
        assert_eq!(OscProgress::percent(130.0), 100);
        assert_eq!(OscProgress::percent(f64::NAN), 0);
    }

    #[test]
    fn links_wrap_safe_urls_only() {
        assert_eq!(
            format_osc8_link("http://127.0.0.1:8545", "127.0.0.1:8545"),
            "\x1b]8;;http://127.0.0.1:8545\x1b\\127.0.0.1:8545\x1b]8;;\x1b\\"
        );
        assert_eq!(
            format_osc8_link("WS://127.0.0.1:8546", "ws"),
            "\x1b]8;;WS://127.0.0.1:8546\x1b\\ws\x1b]8;;\x1b\\"
        );
        assert!(
            format_osc8_link("file:///data/hoodi", "/data/hoodi").starts_with("\x1b]8;;file:///")
        );

        // Rejected targets fall back to the plain, cleaned label.
        for url in [
            "javascript:alert(1)",
            "javascript://alert(1)",
            "data://text/html,hi",
            "http://evil\x1b\\\x1b]2;pwned\x1b\\",
            "http://evil\x07",
            "http://evil\nnext",
            "http://evil host",
            "http://é.example",
            "https://user:pass@rpc.example.com",
            "https://token@rpc.example.com",
            "https://user@host",
            "https://user:pass@host",
            "https://a:b@c\\d",
            "https://host\\@evil.example",
            "HTTPS://user@host/path",
            "ws://user@127.0.0.1:8546",
            "https://user@host?q=1",
            "https://user@host#frag",
            "file://user@host/etc/passwd",
            "http:///no-host",
            "http://:8545",
            "http://[]:8545",
            "http://[::1",
            "https://?q=1",
            "http://",
            "",
        ] {
            assert_eq!(format_osc8_link(url, "label"), "label", "{url:?}");
        }
        // The label is cleaned and cannot end the link early.
        assert_eq!(
            format_osc8_link(
                "https://etherscan.io/block/1",
                "blk\x1b]8;;\x1b\\\x1b]2;x\x07\n1"
            ),
            "\x1b]8;;https://etherscan.io/block/1\x1b\\blk 1\x1b]8;;\x1b\\"
        );
        assert_eq!(format_osc8_link("javascript:alert(1)", "a\x1b[31mb"), "ab");
        assert_eq!(format_osc8_link("https://etherscan.io", "\x1b[0m"), "");
        // An `@` past the authority is a path or query, not userinfo.
        assert!(format_osc8_link("https://example.com/@user", "u").starts_with("\x1b]8;;"));
        assert!(format_osc8_link("file://localhost/data", "d").starts_with("\x1b]8;;"));
    }

    #[test]
    fn link_labels_never_carry_credentials() {
        // Rejected target: the fallback label is masked.
        assert_eq!(
            format_osc8_link("https://user:pass@host", "https://user:pass@host"),
            "https://***@host"
        );
        assert_eq!(
            format_osc8_link("https://token@host", "https://token@host"),
            "https://***@host"
        );
        // Accepted target: the label is masked too.
        assert_eq!(
            format_osc8_link("https://host", "https://user:pass@host"),
            "\x1b]8;;https://host\x1b\\https://***@host\x1b]8;;\x1b\\"
        );
        // Without the capability, the plain label is masked as well.
        assert_eq!(
            format_osc8_link_with_caps(NONE, "https://host", "https://user:pass@host"),
            "https://***@host"
        );
    }

    #[test]
    fn titles_and_labels_mask_secret_assignments() {
        assert_eq!(
            format_osc2_title("ethlambda Bearer jwt_secret=alpha"),
            "\x1b]2;ethlambda Bearer jwt_secret=[REDACTED]\x1b\\"
        );
        assert_eq!(
            format_osc2_title("ethlambda Bearer alpha-secret="),
            "\x1b]2;ethlambda Bearer ***\x1b\\"
        );
        assert_eq!(
            format_osc8_link("https://host", "password=hunter2"),
            "\x1b]8;;https://host\x1b\\password=[REDACTED]\x1b]8;;\x1b\\"
        );
        assert_eq!(
            format_osc8_link_with_caps(NONE, "https://host", "Bearer jwt_secret=alpha"),
            "Bearer jwt_secret=[REDACTED]"
        );
        // A target holding one is no link; an address still is.
        assert_eq!(
            format_osc8_link("https://host/x;password=hunter2", "x"),
            "x"
        );
        assert_eq!(
            format_osc8_link("http://127.0.0.1:5052", "127.0.0.1:5052"),
            "\x1b]8;;http://127.0.0.1:5052\x1b\\127.0.0.1:5052\x1b]8;;\x1b\\"
        );
    }

    #[test]
    fn capability_checked_links_follow_the_console() {
        let over_ssh = OscCapabilities {
            local_file_links: false,
            ..ALL
        };
        assert_eq!(
            format_osc8_link_with_caps(over_ssh, "file:///etc/passwd", "/etc/passwd"),
            "/etc/passwd"
        );
        assert_eq!(
            format_osc8_link_with_caps(over_ssh, "FILE:///etc/passwd", "/etc/passwd"),
            "/etc/passwd"
        );
        assert_eq!(
            format_osc8_link_with_caps(over_ssh, "http://127.0.0.1:8545", "rpc"),
            "\x1b]8;;http://127.0.0.1:8545\x1b\\rpc\x1b]8;;\x1b\\"
        );
        assert!(
            format_osc8_link_with_caps(ALL, "file:///etc/passwd", "/etc/passwd")
                .starts_with("\x1b]8;;file:///etc/passwd")
        );
        for url in ["http://127.0.0.1:8545", "file:///etc/passwd"] {
            assert_eq!(format_osc8_link_with_caps(NONE, url, "x"), "x", "{url}");
        }
    }

    #[test]
    fn file_urls_are_absolute_and_percent_encoded() {
        assert_eq!(
            file_url_from_path(Path::new("/data/hoodi")).as_deref(),
            Some("file:///data/hoodi")
        );
        assert_eq!(
            file_url_from_path(Path::new("/data/my node/jwt.hex")).as_deref(),
            Some("file:///data/my%20node/jwt.hex")
        );
        assert_eq!(
            file_url_from_path(Path::new("/data/\x1b]2;x\x07/ü")).as_deref(),
            Some("file:///data/%1B%5D2%3Bx%07/%C3%BC")
        );
        let relative = file_url_from_path(Path::new("jwt.hex")).expect("relative paths resolve");
        let cwd = std::env::current_dir().expect("current dir");
        assert_eq!(
            relative,
            file_url_from_path(&cwd.join("jwt.hex")).expect("absolute path")
        );
        assert!(relative.starts_with("file:///") && relative.ends_with("/jwt.hex"));
        assert_eq!(file_url_from_path(Path::new("memory")), None);
        assert_eq!(file_url_from_path(Path::new("")), None);
        // Every file URL is a valid link target.
        let url = file_url_from_path(Path::new("/tmp/a b/c")).expect("file url");
        assert!(format_osc8_link(&url, "c").starts_with("\x1b]8;;file:///tmp/a%20b/c\x1b\\"));
    }

    #[test]
    fn explorer_links_cover_public_beacon_networks_only() {
        assert_eq!(
            explorer_slot_url("mainnet", 13_000_000).as_deref(),
            Some("https://beaconcha.in/slot/13000000")
        );
        assert_eq!(
            explorer_slot_url("sepolia", 7).as_deref(),
            Some("https://sepolia.beaconcha.in/slot/7")
        );
        assert_eq!(
            explorer_slot_url("hoodi", 0).as_deref(),
            Some("https://hoodi.beaconcha.in/slot/0")
        );
        assert_eq!(explorer_slot_url("plataberget", 1), None);
        assert_eq!(explorer_slot_url("/path/to/devnet", 1), None);
        assert_eq!(explorer_slot_url("Mainnet", 1), None);
    }

    #[test]
    fn chrome_skips_repeated_titles_and_refreshes_progress() {
        let mut chrome = TerminalChrome::new();
        let mut out = Vec::new();
        chrome.set_title(ALL, "ethlambda · #1", &mut out).unwrap();
        chrome.set_title(ALL, "ethlambda · #1", &mut out).unwrap();
        assert_eq!(out, b"\x1b]2;ethlambda \xc2\xb7 #1\x1b\\");
        chrome.set_title(ALL, "ethlambda · #2", &mut out).unwrap();
        assert_eq!(String::from_utf8_lossy(&out).matches("\x1b]2;").count(), 2);

        let mut out = Vec::new();
        // Nothing to clear yet.
        chrome
            .set_progress(ALL, OscProgress::Clear, &mut out)
            .unwrap();
        assert!(out.is_empty());
        chrome
            .set_progress(ALL, OscProgress::Normal(10), &mut out)
            .unwrap();
        chrome
            .set_progress(ALL, OscProgress::Normal(10), &mut out)
            .unwrap();
        chrome
            .set_progress(ALL, OscProgress::Clear, &mut out)
            .unwrap();
        chrome
            .set_progress(ALL, OscProgress::Clear, &mut out)
            .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "\x1b]9;4;1;10\x1b\\\x1b]9;4;1;10\x1b\\\x1b]9;4;0;0\x1b\\"
        );
    }

    #[test]
    fn chrome_writes_nothing_without_the_capability() {
        let mut chrome = TerminalChrome::new();
        let mut out = Vec::new();
        chrome.set_title(NONE, "ethlambda", &mut out).unwrap();
        chrome
            .set_progress(NONE, OscProgress::Normal(50), &mut out)
            .unwrap();
        chrome
            .set_progress(LINKS_ONLY, OscProgress::Normal(50), &mut out)
            .unwrap();
        chrome.close(&mut out).unwrap();
        assert!(out.is_empty(), "{out:?}");
    }

    #[test]
    fn closing_clears_what_was_set_and_ignores_later_changes() {
        let mut chrome = TerminalChrome::new();
        let mut out = Vec::new();
        chrome
            .set_title(ALL, "ethlambda · syncing", &mut out)
            .unwrap();
        chrome
            .set_progress(ALL, OscProgress::Error(100), &mut out)
            .unwrap();
        out.clear();
        chrome.close(&mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "\x1b]9;4;0;0\x1b\\\x1b]2;\x1b\\"
        );

        let mut out = Vec::new();
        chrome.set_title(ALL, "late title", &mut out).unwrap();
        chrome
            .set_progress(ALL, OscProgress::Normal(5), &mut out)
            .unwrap();
        chrome.close(&mut out).unwrap();
        assert!(out.is_empty(), "{out:?}");

        // A title alone is cleared alone.
        let mut chrome = TerminalChrome::new();
        let mut out = Vec::new();
        chrome.set_title(ALL, "ethlambda", &mut out).unwrap();
        chrome
            .set_progress(ALL, OscProgress::Normal(5), &mut out)
            .unwrap();
        chrome
            .set_progress(ALL, OscProgress::Clear, &mut out)
            .unwrap();
        out.clear();
        chrome.close(&mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "\x1b]2;\x1b\\");
    }

    #[test]
    fn a_fatal_error_bar_stays_red_until_close() {
        let mut chrome = TerminalChrome::new();
        let mut out = Vec::new();
        chrome
            .set_progress(ALL, OscProgress::Normal(40), &mut out)
            .unwrap();
        chrome
            .set_progress(ALL, OscProgress::Error(100), &mut out)
            .unwrap();
        out.clear();
        // A sync or vitals tick racing the shutdown changes nothing.
        for late in [
            OscProgress::Normal(41),
            OscProgress::Indeterminate,
            OscProgress::Warning(10),
            OscProgress::Clear,
        ] {
            chrome.set_progress(ALL, late, &mut out).unwrap();
        }
        assert!(out.is_empty(), "{:?}", String::from_utf8_lossy(&out));
        assert!(chrome.progress_active);
        // Another error still refreshes the red bar.
        chrome
            .set_progress(ALL, OscProgress::Error(100), &mut out)
            .unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "\x1b]9;4;2;100\x1b\\");
        // Close clears it.
        let mut out = Vec::new();
        chrome.close(&mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "\x1b]9;4;0;0\x1b\\");
    }

    #[test]
    fn process_wide_helpers_are_inert_without_an_installed_console() {
        // No test installs the subscriber, so nothing reaches stdout.
        assert_eq!(crate::active_osc_capabilities(), OscCapabilities::default());
        set_terminal_title("ethlambda");
        set_terminal_progress(OscProgress::Normal(1));
        let chrome = CHROME.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(chrome.title, None);
        assert!(!chrome.progress_active);
    }
}
