//! The startup card: the node's configuration, printed once on a pretty console
//! below the node's banner, plus one structured event every other layout and
//! the log files receive.
//!
//! ```text
//! ethlambda v3.0.0-a0a03dcc · beacon · jemalloc
//! network  hoodi
//! data     ./data
//! api      http://127.0.0.1:5052
//! metrics  http://127.0.0.1:5054/metrics
//! p2p      0.0.0.0:9001 (QUIC/TCP) · discv5 0.0.0.0:9000
//! engine   http://localhost:8551
//! logs     pretty · file off
//! ```
//!
//! The banner and the card reach only a pretty console, through
//! [`BANNER_TARGET`] events that no other sink admits: the compact, logfmt and
//! JSON layouts and the log files never carry art or escape sequences, so a
//! `--log.format json` console is valid NDJSON from its first byte. They get the
//! same information, losslessly, from the structured `node.started` event on
//! [`STARTUP_TARGET`], which the pretty console hides because the card already
//! shows it. The banner is the caller's art, written exactly as given.
//!
//! When the terminal supports links (`OSC 8`), the API and metrics addresses
//! open in a browser and the data directory opens locally. The links are
//! invisible: the card reads the same with or without them.

use std::{
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
};

use crate::{
    LogFormat,
    formatters::BANNER_TARGET,
    osc::{OscCapabilities, file_url_from_path, format_osc8_link_with_caps},
    palette::{BOLD, CHROME_STYLE, RESET},
    sanitize::sanitize,
    taint::redact_credentials,
};

/// Target of the structured startup event. The pretty console skips it, since
/// the card shows the same fields.
pub const STARTUP_TARGET: &str = "ethlambda_logging::startup";

/// Event id of the structured startup event.
pub const STARTUP_EVENT_ID: &str = "node.started";

/// Width of the label column (`metrics` plus a space).
const LABEL_WIDTH: usize = 9;
/// Schemes a listener address may name. Never `file`: a listener is a
/// network address, whatever the configured value says.
const LISTENER_SCHEMES: [&str; 2] = ["http", "https"];

/// What the process runs with, as far as the card shows it. Every text is
/// cleaned (credentials masked, escapes stripped) before it is shown or logged,
/// but endpoint URLs should already be reduced with
/// [`crate::redact_endpoint_url`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct StartupSummary {
    /// `ethlambda/v3.0.0-a0a03dcc/x86_64-linux/rustc-v1.97.1`.
    pub version: String,
    /// The sub-command: `node`, `beacon` or `validator`.
    pub command: String,
    pub allocator: String,
    /// The network: a built-in name, a directory, or the lean node id.
    pub network: Option<String>,
    pub data_dir: Option<String>,
    /// `127.0.0.1:5052`.
    pub api_addr: Option<String>,
    /// `127.0.0.1:5054`.
    pub metrics_addr: Option<String>,
    /// `["0.0.0.0:9001 (QUIC/TCP)", "discv5 0.0.0.0:9000"]`. The card joins
    /// them with its own separator, so an ASCII console stays ASCII.
    pub p2p: Vec<String>,
    /// The execution client: a redacted endpoint, `embedded ethrex`, or
    /// `none (no payload validation)`.
    pub execution: Option<String>,
    /// The validator client's beacon nodes, redacted.
    pub beacon_nodes: Vec<String>,
    /// `["pretty", "file /var/log/ethlambda (json)"]`, joined like `p2p`.
    pub logs: Vec<String>,
}

/// The URL a link to a listener opens: `addr` as is when it already names a
/// web scheme, otherwise `http://addr` plus `path`, with an unspecified bind
/// address (`0.0.0.0`, `[::]`) replaced by loopback so the link reaches the
/// node. `None` when `addr` names any other scheme.
fn listener_url(addr: &str, path: &str) -> Option<String> {
    if let Some((given, _)) = addr.split_once("://") {
        let is_web = LISTENER_SCHEMES
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(given));
        return is_web.then(|| addr.to_string());
    }
    let addr = match addr.parse::<SocketAddr>() {
        Ok(socket) if socket.ip().is_unspecified() => {
            let loopback = match socket.ip() {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
            };
            SocketAddr::new(loopback, socket.port()).to_string()
        }
        _ => addr.to_string(),
    };
    Some(format!("http://{addr}{path}"))
}

/// Renders the card. Without `color` the result holds no escape sequence other
/// than the links `caps` allows; with `ascii` the card's own characters are all
/// ASCII. A value that cleaning changed (masked credentials, stripped escapes)
/// is never linked, so a link never carries what the text hides.
pub fn render_startup_card(
    summary: &StartupSummary,
    color: bool,
    ascii: bool,
    caps: OscCapabilities,
) -> String {
    let separator = if ascii { " | " } else { " · " };
    let style = |text: &str, style: &str| {
        if color {
            format!("{style}{text}{RESET}")
        } else {
            text.to_string()
        }
    };
    let join = |parts: &[String]| parts.join(&style(separator, CHROME_STYLE));
    let clean = |value: &str| sanitize(&redact_credentials(value)).into_owned();
    let web_link = |value: &Option<String>, path: &str| {
        let Some(addr) = value.as_deref() else {
            return "off".to_string();
        };
        let label = clean(addr);
        if label != addr {
            return label;
        }
        match listener_url(addr, path) {
            Some(url) => format_osc8_link_with_caps(caps, &url, &url),
            None => label,
        }
    };
    let file_link = |path: &str| {
        let label = clean(path);
        if label != path {
            return label;
        }
        match file_url_from_path(Path::new(path)) {
            Some(url) => format_osc8_link_with_caps(caps, &url, &label),
            None => label,
        }
    };

    let title = join(&[
        style(&clean(&summary.version), BOLD),
        clean(&summary.command),
        clean(&summary.allocator),
    ]);

    let mut rows: Vec<(&str, String)> = Vec::new();
    if let Some(network) = &summary.network {
        rows.push(("network", clean(network)));
    }
    if let Some(data_dir) = &summary.data_dir {
        rows.push(("data", file_link(data_dir)));
    }
    if summary.api_addr.is_some() || summary.command != "validator" {
        rows.push(("api", web_link(&summary.api_addr, "")));
    }
    if summary.metrics_addr.is_some() || summary.command != "validator" {
        rows.push(("metrics", web_link(&summary.metrics_addr, "/metrics")));
    }
    if !summary.p2p.is_empty() {
        let parts: Vec<String> = summary.p2p.iter().map(|part| clean(part)).collect();
        rows.push(("p2p", join(&parts)));
    }
    if let Some(execution) = &summary.execution {
        rows.push(("engine", clean(execution)));
    }
    if !summary.beacon_nodes.is_empty() {
        let nodes: Vec<String> = summary
            .beacon_nodes
            .iter()
            .map(|node| clean(node))
            .collect();
        rows.push(("beacon", join(&nodes)));
    }
    let logs: Vec<String> = summary.logs.iter().map(|part| clean(part)).collect();
    rows.push(("logs", join(&logs)));

    let mut out = String::new();
    let _ = writeln!(out, "{title}");
    for (label, value) in rows {
        let padded = format!("{label:<LABEL_WIDTH$}");
        let _ = writeln!(out, "{}{value}", style(&padded, CHROME_STYLE));
    }
    out
}

/// What a pretty console prints at startup: a blank line, the `banner` exactly
/// as given (the original art, never re-encoded or stripped), a blank line and
/// the card. Without a banner, the blank line and the card.
pub fn render_startup_pretty(
    summary: &StartupSummary,
    banner: Option<&str>,
    color: bool,
    ascii: bool,
    caps: OscCapabilities,
) -> String {
    let mut out = String::from("\n");
    if let Some(art) = banner {
        out.push_str(art);
        if !art.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
    }
    out.push_str(&render_startup_card(summary, color, ascii, caps));
    out
}

/// Prints `banner` and the card on a pretty console (see
/// [`render_startup_pretty`]), then emits the structured `node.started` event
/// that every other layout and the log files receive.
///
/// Follows the installed console ([`crate::init_tracing`]): without one, only
/// the structured event is emitted.
pub fn emit_startup(summary: &StartupSummary, banner: Option<&str>) {
    if let Some(style) = crate::active_console_style()
        && style.format == LogFormat::Pretty
    {
        let text = render_startup_pretty(
            summary,
            banner,
            style.color,
            style.ascii,
            crate::active_osc_capabilities(),
        );
        // The formatter ends every line with a newline; the card already
        // ends in one.
        emit_banner(text.strip_suffix('\n').unwrap_or(&text));
    }
    emit_startup_event(summary);
}

/// Writes `art` exactly as given, followed by a newline, on a pretty console;
/// no other layout and no log file carries it. For the startup and
/// fork-activation banners: pair it with a structured event for everything
/// else.
pub fn emit_banner(art: &str) {
    tracing::info!(target: BANNER_TARGET, "{art}");
}

/// The structured startup event, with every field of the summary.
pub fn emit_startup_event(summary: &StartupSummary) {
    // The ASCII card separator: this line reaches every layout, `--log.ascii` too.
    let p2p = summary.p2p.join(" | ");
    let beacon_nodes = summary.beacon_nodes.join(",");
    let logs = summary.logs.join(" | ");
    tracing::info!(
        target: STARTUP_TARGET,
        event_id = STARTUP_EVENT_ID,
        version = %summary.version,
        command = %summary.command,
        allocator = %summary.allocator,
        network = summary.network.as_deref(),
        data_dir = summary.data_dir.as_deref(),
        api_addr = summary.api_addr.as_deref(),
        metrics_addr = summary.metrics_addr.as_deref(),
        p2p = (!p2p.is_empty()).then_some(p2p.as_str()),
        execution = summary.execution.as_deref(),
        beacon_nodes = (!beacon_nodes.is_empty()).then_some(beacon_nodes.as_str()),
        logs = %logs,
        "Starting ethlambda"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary() -> StartupSummary {
        StartupSummary {
            version: "ethlambda/v3.0.0-a0a03dcc/x86_64-linux/rustc-v1.97.1".to_string(),
            command: "beacon".to_string(),
            allocator: "jemalloc".to_string(),
            network: Some("hoodi".to_string()),
            data_dir: Some("/data/hoodi".to_string()),
            api_addr: Some("0.0.0.0:5052".to_string()),
            metrics_addr: Some("127.0.0.1:5054".to_string()),
            p2p: vec![
                "0.0.0.0:9001 (QUIC/TCP)".to_string(),
                "discv5 0.0.0.0:9000".to_string(),
            ],
            execution: Some("http://localhost:8551".to_string()),
            beacon_nodes: Vec::new(),
            logs: vec!["pretty".to_string(), "file off".to_string()],
        }
    }

    #[test]
    fn the_card_lists_every_configured_part() {
        let card = render_startup_card(&summary(), false, false, OscCapabilities::default());
        let lines: Vec<&str> = card.lines().collect();
        assert_eq!(
            lines[0],
            "ethlambda/v3.0.0-a0a03dcc/x86_64-linux/rustc-v1.97.1 · beacon · jemalloc"
        );
        assert!(lines.contains(&"network  hoodi"), "{card}");
        assert!(lines.contains(&"data     /data/hoodi"), "{card}");
        // An unspecified bind address links to loopback; plain text shows the URL.
        assert!(lines.contains(&"api      http://127.0.0.1:5052"), "{card}");
        assert!(
            lines.contains(&"metrics  http://127.0.0.1:5054/metrics"),
            "{card}"
        );
        assert!(
            lines.contains(&"p2p      0.0.0.0:9001 (QUIC/TCP) · discv5 0.0.0.0:9000"),
            "{card}"
        );
        assert!(lines.contains(&"engine   http://localhost:8551"), "{card}");
        assert!(!card.contains('\x1b'), "{card:?}");
    }

    #[test]
    fn an_ascii_card_is_ascii_and_credentials_never_show() {
        let summary = StartupSummary {
            execution: Some("http://user:pass@el:8551".to_string()),
            ..summary()
        };
        let card = render_startup_card(&summary, false, true, OscCapabilities::default());
        assert!(card.is_ascii(), "{card}");
        assert!(!card.contains("pass"), "{card}");
    }

    #[test]
    fn a_card_masks_secret_assignments_and_padded_tokens() {
        let summary = StartupSummary {
            network: Some("Bearer jwt_secret=alpha".to_string()),
            data_dir: Some("/data/password=hunter2".to_string()),
            execution: Some("Bearer alpha-secret=".to_string()),
            logs: vec!["file api_key=hunter2".to_string()],
            ..summary()
        };
        let card = render_startup_card(&summary, false, false, OscCapabilities::default());
        for secret in ["alpha", "hunter2"] {
            assert!(!card.contains(secret), "{card}");
        }
        let lines: Vec<&str> = card.lines().collect();
        assert!(
            lines.contains(&"network  Bearer jwt_secret=[REDACTED]"),
            "{card}"
        );
        assert!(
            lines.contains(&"data     /data/password=[REDACTED]"),
            "{card}"
        );
        assert!(lines.contains(&"engine   Bearer ***"), "{card}");
        assert!(
            lines.contains(&"logs     file api_key=[REDACTED]"),
            "{card}"
        );
        // Addresses read no differently.
        assert!(lines.contains(&"api      http://127.0.0.1:5052"), "{card}");
        assert!(
            lines.contains(&"p2p      0.0.0.0:9001 (QUIC/TCP) · discv5 0.0.0.0:9000"),
            "{card}"
        );
    }

    #[test]
    fn a_validator_card_shows_its_beacon_nodes_and_no_listeners_it_lacks() {
        let summary = StartupSummary {
            command: "validator".to_string(),
            network: None,
            data_dir: None,
            api_addr: None,
            metrics_addr: None,
            p2p: Vec::new(),
            execution: None,
            beacon_nodes: vec![
                "http://bn-1:5052".to_string(),
                "http://bn-2:5052".to_string(),
            ],
            ..summary()
        };
        let card = render_startup_card(&summary, false, false, OscCapabilities::default());
        assert!(
            card.contains("beacon   http://bn-1:5052 · http://bn-2:5052"),
            "{card}"
        );
        for absent in ["api ", "metrics ", "p2p ", "engine ", "network "] {
            assert!(!card.contains(absent), "{absent}: {card}");
        }
    }

    #[test]
    fn the_pretty_startup_keeps_the_banner_byte_for_byte() {
        let art = "  ▄▄  \n █  █ \n";
        let text = render_startup_pretty(&summary(), Some(art), false, false, Default::default());
        assert!(text.starts_with(&format!("\n{art}\n")), "{text:?}");
        let without = render_startup_pretty(&summary(), None, false, false, Default::default());
        assert!(without.starts_with("\nethlambda/"), "{without:?}");
    }

    #[test]
    fn links_follow_the_capabilities() {
        let caps = OscCapabilities {
            hyperlinks: true,
            local_file_links: true,
            ..OscCapabilities::default()
        };
        let card = render_startup_card(&summary(), false, false, caps);
        assert!(
            card.contains("\x1b]8;;http://127.0.0.1:5052\x1b\\http://127.0.0.1:5052\x1b]8;;\x1b\\"),
            "{card:?}"
        );
        assert!(
            card.contains("\x1b]8;;file:///data/hoodi\x1b\\"),
            "{card:?}"
        );
    }
}
