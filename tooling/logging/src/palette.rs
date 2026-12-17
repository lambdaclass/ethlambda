//! ANSI-16 palette, glyphs and the color/ASCII decisions.
//!
//! Only the 16 standard colors are used, so every terminal theme maps them to
//! readable shades; truecolor is never emitted. Every styled span ends with a
//! full reset (`\x1b[0m`) so bold or dim never leaks into the next span. Levels
//! always carry a text label and a glyph, so color is never the only signal.

use tracing::Level;

use crate::{config::LogColor, subsystem::Subsystem};

pub const RESET: &str = "\x1b[0m";
/// Ends bold or dim without touching the foreground color.
pub const RESET_INTENSITY: &str = "\x1b[22m";
pub const DEFAULT_FOREGROUND: &str = "\x1b[39m";
pub const BOLD: &str = "\x1b[1m";
pub const DIM: &str = "\x1b[2m";
pub const RED: &str = "\x1b[31m";
pub const GREEN: &str = "\x1b[32m";
pub const YELLOW: &str = "\x1b[33m";
pub const BLUE: &str = "\x1b[34m";
pub const MAGENTA: &str = "\x1b[35m";
pub const CYAN: &str = "\x1b[36m";

pub const ERROR_STYLE: &str = "\x1b[1;31m";
pub const WARN_STYLE: &str = "\x1b[1;33m";
pub const INFO_STYLE: &str = GREEN;
pub const DEBUG_STYLE: &str = BLUE;
pub const TRACE_STYLE: &str = MAGENTA;
/// Timestamps, separators, `key=`, rules and other chrome.
pub const CHROME_STYLE: &str = DIM;
/// Actionable hints.
pub const HINT_STYLE: &str = CYAN;
/// Identifiers: slots, epochs, roots, checkpoints, validator indices, peers.
pub const IDENT_STYLE: &str = CYAN;

/// Style for a level label.
pub fn level_style(level: Level) -> &'static str {
    match level {
        Level::ERROR => ERROR_STYLE,
        Level::WARN => WARN_STYLE,
        Level::INFO => INFO_STYLE,
        Level::DEBUG => DEBUG_STYLE,
        Level::TRACE => TRACE_STYLE,
    }
}

/// Five-column level label, so messages line up.
pub fn level_label(level: Level) -> &'static str {
    match level {
        Level::ERROR => "ERROR",
        Level::WARN => "WARN ",
        Level::INFO => "INFO ",
        Level::DEBUG => "DEBUG",
        Level::TRACE => "TRACE",
    }
}

/// Style for a subsystem badge.
pub fn subsystem_style(subsystem: Subsystem) -> &'static str {
    match subsystem {
        Subsystem::Node => BOLD,
        Subsystem::Beacon | Subsystem::Lean | Subsystem::Fork => GREEN,
        Subsystem::Engine | Subsystem::Ethrex | Subsystem::Sign => MAGENTA,
        Subsystem::Sync | Subsystem::Rpc | Subsystem::Val | Subsystem::Da => CYAN,
        Subsystem::P2p | Subsystem::Gossip => BLUE,
        Subsystem::Store => YELLOW,
        Subsystem::Perf | Subsystem::Logs => DIM,
    }
}

/// Glyph set; the ASCII set is used when the terminal can't render Unicode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Glyphs {
    pub error: &'static str,
    pub warn: &'static str,
    pub info: &'static str,
    pub debug: &'static str,
    pub success: &'static str,
    pub continuation: &'static str,
    pub hint: &'static str,
    pub milestone: &'static str,
    pub heartbeat: &'static str,
    pub separator: &'static str,
    pub ellipsis: &'static str,
    pub bullet: &'static str,
    pub times: &'static str,
}

pub const UNICODE_GLYPHS: Glyphs = Glyphs {
    error: "✖",
    warn: "▲",
    info: "●",
    debug: "·",
    success: "✓",
    continuation: "↳",
    hint: "╰",
    milestone: "◆",
    heartbeat: "♥",
    separator: "│",
    ellipsis: "…",
    bullet: "•",
    times: "×",
};

pub const ASCII_GLYPHS: Glyphs = Glyphs {
    error: "x",
    warn: "!",
    info: "*",
    debug: ".",
    success: "+",
    continuation: "->",
    hint: "|",
    milestone: "#",
    heartbeat: "-",
    separator: "|",
    ellipsis: "..",
    bullet: "-",
    times: "x",
};

impl Glyphs {
    pub fn for_mode(ascii: bool) -> &'static Glyphs {
        if ascii {
            &ASCII_GLYPHS
        } else {
            &UNICODE_GLYPHS
        }
    }

    /// Glyph shown next to a level label.
    pub fn level(&self, level: Level) -> &'static str {
        match level {
            Level::ERROR => self.error,
            Level::WARN => self.warn,
            Level::INFO => self.info,
            Level::DEBUG | Level::TRACE => self.debug,
        }
    }
}

fn is_set(value: Option<String>) -> bool {
    value.is_some_and(|value| !value.is_empty())
}

/// Decides whether a terminal-bound sink gets colors, in this order:
/// 1. `--log.color always|never` (or `ETHLAMBDA_LOG_COLOR`);
/// 2. a non-empty `NO_COLOR` disables color (<https://no-color.org>);
/// 3. a non-empty `FORCE_COLOR` or `CLICOLOR_FORCE` other than `0` enables it;
/// 4. otherwise, color only when the destination is a terminal.
///
/// Callers apply this to the pretty console layout only: the compact, logfmt and
/// JSON layouts and the file sink never carry escape sequences.
pub fn resolve_color(
    cli_color: LogColor,
    is_terminal: bool,
    env_lookup: impl Fn(&str) -> Option<String>,
) -> bool {
    match cli_color {
        LogColor::Always => return true,
        LogColor::Never => return false,
        LogColor::Auto => {}
    }
    if is_set(env_lookup("NO_COLOR")) {
        return false;
    }
    for variable in ["FORCE_COLOR", "CLICOLOR_FORCE"] {
        if let Some(value) = env_lookup(variable)
            && !value.is_empty()
            && value != "0"
        {
            return true;
        }
    }
    is_terminal
}

/// Decides whether glyphs fall back to ASCII: on `--log.ascii`, on `TERM=dumb`,
/// or when the locale (`LC_ALL`, then `LC_CTYPE`, then `LANG`; the first one set
/// wins) is not UTF-8. With no locale variable set, UTF-8 is assumed, which is
/// what service managers and containers that leave them unset deliver in practice.
pub fn resolve_ascii(cli_ascii: bool, env_lookup: impl Fn(&str) -> Option<String>) -> bool {
    if cli_ascii {
        return true;
    }
    if env_lookup("TERM").is_some_and(|term| term == "dumb") {
        return true;
    }
    let locale = ["LC_ALL", "LC_CTYPE", "LANG"]
        .into_iter()
        .find_map(|variable| env_lookup(variable).filter(|value| !value.is_empty()));
    match locale {
        Some(locale) => {
            let locale = locale.to_ascii_lowercase();
            !(locale.contains("utf-8") || locale.contains("utf8"))
        }
        None => false,
    }
}

/// Environment lookup backed by the process environment.
pub fn process_env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        move |name| map.get(name).cloned()
    }

    #[test]
    fn explicit_flag_wins_over_environment_and_terminal() {
        let hostile = env(&[("NO_COLOR", "1"), ("FORCE_COLOR", "1")]);
        assert!(resolve_color(LogColor::Always, false, &hostile));
        assert!(!resolve_color(LogColor::Never, true, &hostile));
    }

    #[test]
    fn no_color_beats_force_color_and_terminal() {
        let both = env(&[("NO_COLOR", "1"), ("FORCE_COLOR", "1")]);
        assert!(!resolve_color(LogColor::Auto, true, both));
        // An empty NO_COLOR is ignored, per no-color.org.
        assert!(resolve_color(
            LogColor::Auto,
            true,
            env(&[("NO_COLOR", "")])
        ));
    }

    #[test]
    fn force_color_enables_color_off_terminal() {
        assert!(resolve_color(
            LogColor::Auto,
            false,
            env(&[("FORCE_COLOR", "1")])
        ));
        assert!(resolve_color(
            LogColor::Auto,
            false,
            env(&[("CLICOLOR_FORCE", "yes")])
        ));
        assert!(!resolve_color(
            LogColor::Auto,
            false,
            env(&[("FORCE_COLOR", "0")])
        ));
        assert!(!resolve_color(
            LogColor::Auto,
            false,
            env(&[("CLICOLOR_FORCE", "")])
        ));
    }

    #[test]
    fn terminal_decides_when_nothing_else_is_set() {
        assert!(resolve_color(LogColor::Auto, true, env(&[])));
        assert!(!resolve_color(LogColor::Auto, false, env(&[])));
    }

    #[test]
    fn ascii_fallback_follows_flag_term_and_locale() {
        assert!(resolve_ascii(true, env(&[("LANG", "en_US.UTF-8")])));
        assert!(resolve_ascii(false, env(&[("TERM", "dumb")])));
        assert!(resolve_ascii(false, env(&[("LANG", "C")])));
        assert!(resolve_ascii(
            false,
            env(&[("LC_ALL", "POSIX"), ("LANG", "en_US.UTF-8")])
        ));
        assert!(!resolve_ascii(false, env(&[("LC_CTYPE", "C.utf8")])));
        assert!(!resolve_ascii(false, env(&[("LANG", "en_US.UTF-8")])));
        assert!(!resolve_ascii(false, env(&[])));
    }

    #[test]
    fn level_labels_are_five_columns() {
        for level in [
            Level::ERROR,
            Level::WARN,
            Level::INFO,
            Level::DEBUG,
            Level::TRACE,
        ] {
            assert_eq!(level_label(level).len(), 5);
        }
    }
}
