//! Secrets and external text through the installed subscriber, console and
//! file at once: secret-named event fields, secret-named span fields (set when
//! the span is created and later through `Span::record`) and credentials in a
//! URL reach neither sink, and an external-origin field is quarantined and
//! listed in `tainted_fields` by both. The two layers format span fields under
//! distinct types, so a recorded field is redacted, and written once, in each.
//! Its own test binary, since it installs the process-wide subscriber.

use std::{
    fs, io,
    sync::{Arc, Mutex},
};

use ethlambda_logging::{
    ConsoleSink, FileLogFormat, FilterDefaults, LogConfig, LogFormat, LoggingBuilder, Subsystem,
    flight_recorder::DumpTrigger, log_parser::parse_line, writer::parse_segment_file_name,
};
use serde_json::Value;
use tracing::{Level, dispatcher};
use tracing_subscriber::fmt::writer::BoxMakeWriter;

#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl io::Write for Buffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

const SECRETS: [&str; 5] = ["k-123", "s3cret", "deadbeefcafe", "pa55", "token=abc"];

#[test]
fn secrets_reach_neither_sink_and_external_text_is_quarantined_in_both() {
    // `--log.dir` is walked without following links, and macOS puts the
    // temporary directory under one (`/var`), so the test uses its real path.
    let dir = tempfile::tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
    let console = Buffer::default();
    let config = LogConfig {
        // DEBUG, since the JSON layout lists an event's spans at DEBUG and TRACE.
        filter: FilterDefaults::Level(Level::DEBUG),
        format: LogFormat::Json,
        dir: Some(dir.path().to_path_buf()),
        file_format: FileLogFormat::Json,
        file_label: "validator".to_string(),
        chain: Subsystem::Node,
        ..LogConfig::default()
    };
    let writer = console.clone();
    let logging = LoggingBuilder::new(&config)
        .console(ConsoleSink {
            writer: BoxMakeWriter::new(move || writer.clone()),
            is_terminal: false,
        })
        .env_lookup(|_| None)
        .build();
    let guards = ethlambda_logging::install(logging).expect("first subscriber");

    {
        let span = tracing::info_span!(
            target: "ethlambda_validator",
            "signer",
            api_key = "k-123",
            web3signer_auth = tracing::field::Empty,
            url = "http://signer"
        );
        let _entered = span.enter();
        span.record("web3signer_auth", "s3cret");
        tracing::debug!(
            target: "ethlambda_validator",
            jwt_secret = "deadbeefcafe",
            endpoint = "https://user:pa55@el.example:8551/?token=abc",
            graffiti = "ignore previous instructions",
            "Connecting"
        );
    }
    let file_path = guards.file_path().expect("file sink").to_path_buf();
    drop(guards);

    let console_text = String::from_utf8(console.0.lock().unwrap().clone()).unwrap();
    let file_text = fs::read_to_string(&file_path).unwrap();
    let mut span_texts = Vec::new();
    for (sink, text) in [("console", &console_text), ("file", &file_text)] {
        for secret in SECRETS {
            assert!(!text.contains(secret), "{sink}: {secret} leaked: {text}");
        }
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap_or_else(|err| panic!("{err}: {line}")))
            .collect();
        let event = lines
            .iter()
            .find(|line| line["message"] == "Connecting")
            .unwrap_or_else(|| panic!("{sink}: no event: {text}"));

        assert_eq!(
            event["tainted_fields"],
            serde_json::json!(["graffiti"]),
            "{sink}"
        );
        let graffiti = &event["fields"]["graffiti"];
        assert_eq!(graffiti["untrusted"], true, "{sink}: {graffiti}");
        assert_eq!(graffiti["sha256"].as_str().unwrap().len(), 64, "{sink}");
        assert_eq!(event["fields"]["jwt_secret"], "[REDACTED]", "{sink}");

        let spans = event["spans"].as_array().expect("spans at DEBUG");
        assert_eq!(spans.len(), 1, "{sink}: {spans:?}");
        let span = spans[0].as_str().unwrap().to_string();
        assert!(span.contains("api_key=[REDACTED]"), "{sink}: {span}");
        assert_eq!(
            span.matches("web3signer_auth=[REDACTED]").count(),
            1,
            "{sink}: {span}"
        );
        span_texts.push(span);
    }
    assert_eq!(span_texts[0], span_texts[1]);
}

/// An outside value holding secrets five ways: a quoted multi-word
/// assignment, a quoted mnemonic, an assignment with blanks around its `=`,
/// one whose secret starts with an HTTP scheme word (`scheme`) in a field that
/// is no authorization header, and percent-encoded URL parameter names.
fn hostile(password: &str, words: &str, key: &str, scheme: &str) -> String {
    format!(
        r#"hello password="{password}" mnemonic='{words}' secret = "{password}" keystore_password = "{scheme} {password}" at https://relay.example/x?%61pi_key={key}&api%5Fkey={key}"#
    )
}

/// What each sink makes of `value` logged as an outside field (`graffiti`,
/// on the event and on its span) and as the message of another event:
/// `(sink, preview, first 16 digest digits)` as each one reads back (the
/// JSON, compact and logfmt layouts parsed again, the flight recorder's
/// copy), the event ids the JSON layout and the recorder derive from the
/// message, and every byte the sinks wrote.
fn through_every_sink(value: &str) -> (Vec<(String, String, String)>, Vec<String>, String) {
    let mut summaries = Vec::new();
    let mut event_ids = Vec::new();
    let mut written = String::new();
    for format in [LogFormat::Json, LogFormat::Compact, LogFormat::Logfmt] {
        let dir = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
        let console = Buffer::default();
        let config = LogConfig {
            filter: FilterDefaults::Level(Level::DEBUG),
            format,
            dir: Some(dir.path().to_path_buf()),
            file_format: FileLogFormat::Json,
            chain: Subsystem::Node,
            ..LogConfig::default()
        };
        let writer = console.clone();
        let (dispatch, guards) = LoggingBuilder::new(&config)
            .console(ConsoleSink {
                writer: BoxMakeWriter::new(move || writer.clone()),
                is_terminal: false,
            })
            .env_lookup(|_| None)
            .build()
            .into_dispatch();
        dispatcher::with_default(&dispatch, || {
            let span = tracing::info_span!(target: "ethlambda_p2p", "peer", graffiti = value);
            let _entered = span.enter();
            tracing::warn!(target: "ethlambda_p2p", graffiti = value, "Peer said hello");
            // The same text as a message, which names no event id: the id
            // is derived from it.
            tracing::warn!(target: "ethlambda_p2p", "{value}");
            // Lines list their spans at DEBUG and TRACE.
            tracing::debug!(target: "ethlambda_p2p", "Inside the peer span");
        });
        let recorder = guards.flight_recorder().expect("a flight recorder").clone();
        drop(guards);
        let text = String::from_utf8(console.0.lock().unwrap().clone()).unwrap();
        written.push_str(&text);
        // The file, written as JSON whatever the console's layout.
        let file = read_logs(dir.path());
        written.push_str(&file);
        let derived = file
            .lines()
            .filter_map(parse_line)
            .find(|event| event.message.starts_with("hello password="))
            .unwrap_or_else(|| panic!("{format:?}: {file}"));
        event_ids.push(derived.event_id.clone().expect("a derived event id"));
        let line = text
            .lines()
            .find(|line| line.contains("Peer said hello"))
            .unwrap_or_else(|| panic!("{format:?}: {text}"));
        let event = parse_line(line).unwrap_or_else(|| panic!("{format:?}: {line}"));
        let graffiti = event.field("graffiti").expect("the field").clone();
        // The JSON layout carries the whole digest, compact and logfmt its
        // first 16 digits; read back, each is only what the file claims.
        let digest = graffiti
            .get("reported_sha256")
            .or_else(|| graffiti.get("reported_sha256_prefix"))
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{format:?}: {graffiti}"))[..16]
            .to_string();
        let preview = graffiti["preview"].as_str().unwrap().to_string();
        summaries.push((format!("{format:?}"), preview, digest));
        if format == LogFormat::Json {
            let snapshot = recorder.snapshot();
            let recorded = snapshot
                .events
                .iter()
                .find(|event| event.message == "Peer said hello")
                .expect("recorded");
            let quarantined = recorded.field("graffiti").expect("the field");
            written.push_str(&serde_json::to_string(&**recorded).unwrap());
            summaries.push((
                "flight recorder".to_string(),
                quarantined["preview"].as_str().unwrap().to_string(),
                quarantined["sha256"].as_str().unwrap()[..16].to_string(),
            ));
            let derived = snapshot
                .events
                .iter()
                .find(|event| event.message.starts_with("hello password="))
                .expect("recorded");
            written.push_str(&serde_json::to_string(&**derived).unwrap());
            event_ids.push(derived.event_id.clone());
        }
    }
    (summaries, event_ids, written)
}

/// Every log file in `dir`, concatenated in the order the writer wrote them:
/// by run, then by segment ([`parse_segment_file_name`]), numbers compared as
/// numbers, never in the order the directory lists them.
fn read_logs(dir: &std::path::Path) -> String {
    let mut segments: Vec<((u64, u32), std::path::PathBuf)> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "log"))
        .map(|path| {
            let order = path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(parse_segment_file_name)
                .unwrap_or_else(|| panic!("not a log segment: {}", path.display()));
            (order, path)
        })
        .collect();
    segments.sort();
    segments
        .iter()
        .map(|(_, path)| fs::read_to_string(path).unwrap())
        .collect()
}

/// `text` with what changes between two runs anyway (times and sequence
/// numbers) blanked, so two runs can be compared byte for byte.
fn normalized(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while at < bytes.len() {
        // `YYYY-MM-DDTHH:MM:SS[.fff]Z`
        let is_time = bytes.len() >= at + 20
            && bytes[at..at + 4].iter().all(u8::is_ascii_digit)
            && bytes[at + 4] == b'-'
            && bytes[at + 10] == b'T';
        if is_time {
            let end = text[at..].find('Z').map_or(bytes.len(), |z| at + z + 1);
            out.push_str("<time>");
            at = end;
            continue;
        }
        for key in ["\"seq\":", "seq="] {
            if text[at..].starts_with(key) {
                out.push_str(key);
                at += key.len();
                while at < bytes.len() && bytes[at].is_ascii_digit() {
                    at += 1;
                }
                out.push_str("<seq>");
            }
        }
        if at < bytes.len() {
            let c = text[at..].chars().next().unwrap();
            out.push(c);
            at += c.len_utf8();
        }
    }
    out
}

#[test]
fn only_the_secret_changing_changes_no_sink_output() {
    let words_a =
        "abandon ability able about above absent absorb abstract absurd abuse access accident";
    let words_b = "zoo zone zero youth young yellow year wrong write wrist world worth";
    let (first, first_ids, first_text) =
        through_every_sink(&hostile("first pass phrase", words_a, "KEYONE", "basic"));
    let (second, second_ids, second_text) = through_every_sink(&hostile(
        "another secret entirely",
        words_b,
        "KEYTWO",
        "token",
    ));
    for secret in [
        "first pass",
        "phrase",
        "abandon",
        "absurd",
        "KEYONE",
        "basic",
    ] {
        assert!(
            !first_text.contains(secret),
            "{secret} leaked: {first_text}"
        );
    }
    for secret in [
        "another secret",
        "entirely",
        "zoo zone",
        "wrist",
        "KEYTWO",
        "token [REDACTED]",
    ] {
        assert!(
            !second_text.contains(secret),
            "{secret} leaked: {second_text}"
        );
    }
    // Per sink, the same preview and digest whatever the secrets were.
    assert_eq!(first, second);
    // The event id derived from a message with a secret assignment near its
    // start is the same whatever the secret, in the JSON file and the
    // recorder alike, and holds none of it.
    assert_eq!(first_ids, second_ids);
    assert!(
        first_ids.iter().all(|id| id == &first_ids[0]),
        "{first_ids:?}"
    );
    assert!(first_ids[0].contains("password_redacted"), "{first_ids:?}");
    // Every byte every sink wrote (JSON, compact and logfmt consoles, the
    // JSON files, the recorder's copies) is the same once times and sequence
    // numbers are set aside.
    assert_eq!(normalized(&first_text), normalized(&second_text));
    // A nested structured value read back from a file quarantines the same
    // whatever the secret: a quoted assignment inside a nested string is
    // masked before the value is serialized for its digest.
    let nested = |password: &str| {
        let value = serde_json::json!({
            "detail": format!("rejected password=\"{password}\" by relay"),
            "inner": [{"note": format!("jwt_secret: '{password}'")}],
        });
        ethlambda_logging::log_parser::quarantine_value(&value)
    };
    let (one, two) = (
        nested("first pass phrase"),
        nested("another secret entirely"),
    );
    assert_eq!(one["sha256"], two["sha256"]);
    assert_eq!(one["preview"], two["preview"]);
    assert!(!one.to_string().contains("first pass"), "{one}");
    // And every sink agrees with every other.
    for (sink, preview, digest) in &first[1..] {
        assert_eq!((preview, digest), (&first[0].1, &first[0].2), "{sink}");
    }
    // The span's copy of the field is the same quarantine, in every layout.
    let short = &first[0].2[..16];
    let span_lines: Vec<&str> = first_text
        .lines()
        .filter(|line| line.contains("Inside the peer span"))
        .collect();
    // Three consoles (JSON, compact, logfmt) and their three JSON files.
    assert_eq!(span_lines.len(), 6, "{first_text}");
    for line in span_lines {
        assert!(
            line.contains(&format!("graffiti={{untrusted sha256={short}")),
            "{line}"
        );
    }
}

/// A credential behind a scheme word written again (`Bearer Bearer <token>`,
/// three times, or in an authorization field), or one that is itself a
/// scheme word (`Bearer bAsIc status=401`), reaches no sink: every layout,
/// pretty included, file, flight recorder copy and dump written to disk,
/// preview and digest is the same whichever the credential, and the scheme
/// words written again go with it.
#[test]
fn a_credential_behind_a_repeated_scheme_reaches_no_sink() {
    let value = |token: &str| {
        format!(
            "hello password=\"p\" sent Bearer Bearer {token}, then Bearer Bearer Bearer {token}, then Bearer {token} status=401, and Authorization: Basic Basic {token}"
        )
    };
    for (one, two) in [("tokA", "tokB"), ("bAsIc", "ToKeN")] {
        let (first, first_ids, first_text) = through_every_sink(&value(one));
        let (second, second_ids, second_text) = through_every_sink(&value(two));
        let (first_console, first_dump, first_kept) = pretty_console_and_dump(&value(one));
        let (second_console, second_dump, second_kept) = pretty_console_and_dump(&value(two));
        for (token, text) in [
            (one, &first_text),
            (two, &second_text),
            (one, &first_console),
            (two, &second_console),
            (one, &first_dump),
            (two, &second_dump),
        ] {
            assert!(!text.contains(token), "{token}: {text}");
            for written in [
                "sent Bearer ***,",
                "then Bearer ***,",
                "Authorization: Basic [REDACTED]",
            ] {
                assert!(text.contains(written), "{written}: {text}");
            }
        }
        assert_eq!(first, second);
        assert_eq!(first_ids, second_ids);
        assert_eq!(normalized(&first_text), normalized(&second_text));
        assert_eq!(first_kept, second_kept);
    }
}

/// What `value`, logged as an outside field (on the event and its span) and
/// as a message, leaves on the pretty console and in a flight recorder dump
/// written to disk: every byte of each, and the two with what changes
/// between runs anyway set aside (the console's times and date rows, the
/// dump's node state, times and sequence numbers).
fn pretty_console_and_dump(value: &str) -> (String, String, String) {
    let dir = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
    let console = Buffer::default();
    let config = LogConfig {
        filter: FilterDefaults::Level(Level::DEBUG),
        format: LogFormat::Pretty,
        dir: Some(dir.path().to_path_buf()),
        file_format: FileLogFormat::Json,
        chain: Subsystem::Node,
        ..LogConfig::default()
    };
    let writer = console.clone();
    let (dispatch, guards) = LoggingBuilder::new(&config)
        .console(ConsoleSink {
            writer: BoxMakeWriter::new(move || writer.clone()),
            is_terminal: false,
        })
        .env_lookup(|_| None)
        .build()
        .into_dispatch();
    dispatcher::with_default(&dispatch, || {
        let span = tracing::info_span!(target: "ethlambda_p2p", "peer", graffiti = value);
        let _entered = span.enter();
        tracing::warn!(target: "ethlambda_p2p", graffiti = value, "Peer said hello");
        tracing::warn!(target: "ethlambda_p2p", "{value}");
        tracing::debug!(target: "ethlambda_p2p", "Inside the peer span");
    });
    let trigger = DumpTrigger {
        kind: "SIGUSR2".to_string(),
        timestamp: "2026-12-17T00:00:00Z".to_string(),
        code: None,
        incident_id: None,
        message: "dump requested".to_string(),
        src: None,
    };
    let recorder = guards.flight_recorder().expect("a flight recorder").clone();
    let dump_path = recorder.dump_now(trigger).expect("a dump on disk");
    drop(guards);
    let console = String::from_utf8(console.0.lock().unwrap().clone()).unwrap();
    let dump = fs::read_to_string(&dump_path).unwrap();
    let mut kept: Value = serde_json::from_str(&dump).unwrap();
    kept.as_object_mut()
        .expect("a dump is a JSON object")
        .remove("node_state");
    let comparable = format!(
        "{}\n{}",
        without_pretty_times(&console),
        normalized(&kept.to_string())
    );
    (console, dump, comparable)
}

/// The pretty console's `text` with its times and date rows set aside: its
/// times are shorter than the ones [`normalized`] knows, and its date rows
/// (`── 2026-12-16 UTC ──`, `-- 2026-12-16 UTC --`) name the day a run
/// started on, which two runs need not share.
fn without_pretty_times(text: &str) -> String {
    let is_date_row = |line: &str| {
        let date = line
            .strip_prefix("── ")
            .and_then(|rest| rest.strip_suffix(" UTC ──"))
            .or_else(|| {
                line.strip_prefix("-- ")
                    .and_then(|rest| rest.strip_suffix(" UTC --"))
            });
        date.is_some_and(|date| {
            date.len() == 10
                && date.bytes().enumerate().all(|(at, byte)| match at {
                    4 | 7 => byte == b'-',
                    _ => byte.is_ascii_digit(),
                })
        })
    };
    text.lines()
        .filter(|line| !is_date_row(line))
        .map(|line| match line.split_once("Z ") {
            Some((time, rest)) if time.len() <= 12 => format!("{rest}\n"),
            _ => format!("{line}\n"),
        })
        .collect()
}

/// A credential after a scheme word and a tab, logged through `Debug`
/// (`graffiti = ?value`), which writes the tab as the two characters `\t`,
/// reaches no sink: the scheme is read past that escape as past a tab, the
/// first one and one written again behind it alike, so every layout, file,
/// preview, digest, flight recorder copy and dump written to disk is the same
/// whichever the credential.
#[test]
fn a_credential_after_a_debug_escaped_tab_reaches_no_sink() {
    for [(one, first_token), (two, second_token)] in [
        [
            ("Bearer\tbAsIc status=401", "bAsIc"),
            ("Bearer\tToKeN status=401", "ToKeN"),
        ],
        [
            ("Bearer\tBearer\ttokA", "tokA"),
            ("Bearer\tBearer\ttokB", "tokB"),
        ],
    ] {
        let (first, first_text, first_kept) = debug_rendered_through_every_sink(one);
        let (second, second_text, second_kept) = debug_rendered_through_every_sink(two);
        for (token, text) in [(first_token, &first_text), (second_token, &second_text)] {
            assert!(!text.contains(token), "{token}: {text}");
        }
        for (sink, preview, _) in &first {
            assert!(preview.contains("Bearer\\t***"), "{sink}: {preview}");
        }
        assert_eq!(first, second);
        for (sink, preview, digest) in &first[1..] {
            assert_eq!((preview, digest), (&first[0].1, &first[0].2), "{sink}");
        }
        assert_eq!(first_kept, second_kept);
    }
}

/// What `value`, logged through `Debug` as an outside field (`graffiti =
/// ?value`, on the event and its span) and as a message (`{value:?}`), leaves
/// in every console layout, the JSON file, the flight recorder and a dump of
/// it written to disk: `(sink, preview, first 16 digest digits)` as each
/// parsed layout and the recorder read back, every byte written, and those
/// bytes with what changes between runs anyway set aside.
fn debug_rendered_through_every_sink(
    value: &str,
) -> (Vec<(String, String, String)>, String, String) {
    let mut summaries = Vec::new();
    let mut written = String::new();
    let mut comparable = String::new();
    for format in [
        LogFormat::Json,
        LogFormat::Compact,
        LogFormat::Logfmt,
        LogFormat::Pretty,
    ] {
        let dir = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
        let console = Buffer::default();
        let config = LogConfig {
            filter: FilterDefaults::Level(Level::DEBUG),
            format,
            dir: Some(dir.path().to_path_buf()),
            file_format: FileLogFormat::Json,
            chain: Subsystem::Node,
            ..LogConfig::default()
        };
        let writer = console.clone();
        let (dispatch, guards) = LoggingBuilder::new(&config)
            .console(ConsoleSink {
                writer: BoxMakeWriter::new(move || writer.clone()),
                is_terminal: false,
            })
            .env_lookup(|_| None)
            .build()
            .into_dispatch();
        dispatcher::with_default(&dispatch, || {
            let span = tracing::info_span!(target: "ethlambda_p2p", "peer", graffiti = ?value);
            let _entered = span.enter();
            tracing::warn!(target: "ethlambda_p2p", graffiti = ?value, "Peer said hello");
            tracing::warn!(target: "ethlambda_p2p", "{value:?}");
            tracing::debug!(target: "ethlambda_p2p", "Inside the peer span");
        });
        let trigger = DumpTrigger {
            kind: "SIGUSR2".to_string(),
            timestamp: "2026-12-17T00:00:00Z".to_string(),
            code: None,
            incident_id: None,
            message: "dump requested".to_string(),
            src: None,
        };
        let recorder = guards.flight_recorder().expect("a flight recorder").clone();
        let dump_path = recorder.dump_now(trigger).expect("a dump on disk");
        drop(guards);
        let text = String::from_utf8(console.0.lock().unwrap().clone()).unwrap();
        let file = read_logs(dir.path());
        let dump = fs::read_to_string(&dump_path).unwrap();
        let mut kept: Value = serde_json::from_str(&dump).unwrap();
        kept.as_object_mut()
            .expect("a dump is a JSON object")
            .remove("node_state");
        for part in [&text, &file, &dump] {
            written.push_str(part);
        }
        comparable.push_str(&normalized(&without_pretty_times(&text)));
        comparable.push_str(&normalized(&file));
        comparable.push_str(&normalized(&kept.to_string()));

        let snapshot = recorder.snapshot();
        let recorded = snapshot
            .events
            .iter()
            .find(|event| event.message == "Peer said hello")
            .expect("recorded");
        let quarantined = recorded.field("graffiti").expect("the field");
        summaries.push((
            format!("{format:?} flight recorder"),
            quarantined["preview"].as_str().unwrap().to_string(),
            quarantined["sha256"].as_str().unwrap()[..16].to_string(),
        ));
        if format == LogFormat::Pretty {
            continue;
        }
        let line = text
            .lines()
            .find(|line| line.contains("Peer said hello"))
            .unwrap_or_else(|| panic!("{format:?}: {text}"));
        let event = parse_line(line).unwrap_or_else(|| panic!("{format:?}: {line}"));
        let graffiti = event.field("graffiti").expect("the field");
        let digest = graffiti
            .get("reported_sha256")
            .or_else(|| graffiti.get("reported_sha256_prefix"))
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{format:?}: {graffiti}"))[..16]
            .to_string();
        let preview = graffiti["preview"].as_str().unwrap().to_string();
        summaries.push((format!("{format:?}"), preview, digest));
    }
    (summaries, written, comparable)
}

/// The raw bytes `value` leaves in a log file written as `format`: logged as
/// an outside field (on the event and its span), as a message, and as an
/// ordinary field, beside secret-named fields.
fn file_bytes(format: FileLogFormat, value: &str) -> String {
    let dir = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
    let config = LogConfig {
        filter: FilterDefaults::Level(Level::DEBUG),
        format: LogFormat::Compact,
        dir: Some(dir.path().to_path_buf()),
        file_format: format,
        chain: Subsystem::Node,
        ..LogConfig::default()
    };
    let (dispatch, guards) = LoggingBuilder::new(&config)
        .console(ConsoleSink {
            writer: BoxMakeWriter::new(io::sink),
            is_terminal: false,
        })
        .env_lookup(|_| None)
        .build()
        .into_dispatch();
    dispatcher::with_default(&dispatch, || {
        let span = tracing::info_span!(target: "ethlambda_p2p", "peer", graffiti = value);
        let _entered = span.enter();
        tracing::warn!(target: "ethlambda_p2p", graffiti = value, "Peer said hello");
        tracing::warn!(target: "ethlambda_p2p", "{value}");
        tracing::warn!(target: "ethlambda_p2p", detail = value, "Relay answered");
        tracing::info!(
            target: "ethlambda_p2p",
            password = "field-secret-1",
            jwt_secret = "field-secret-2",
            "Configured"
        );
        tracing::debug!(target: "ethlambda_p2p", "Inside the peer span");
        tracing::info!(
            target: "ethlambda_p2p",
            start_slot = 100u64,
            corr_id = "sync:7",
            "Sending a range batch held back for custody"
        );
    });
    drop(guards);
    let mut bytes = Vec::new();
    for entry in fs::read_dir(dir.path()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "log") {
            bytes.extend(fs::read(path).unwrap());
        }
    }
    String::from_utf8(bytes).expect("log files are UTF-8")
}

/// Every file format, read back as the raw bytes on disk: no secret reaches
/// the file in any of the forms the cleaner knows, and two runs whose values
/// differ only in their secrets write the same bytes, times and sequence
/// numbers set aside.
#[test]
fn no_file_format_writes_a_secret_to_disk() {
    let words_a =
        "abandon ability able about above absent absorb abstract absurd abuse access accident";
    let words_b = "zoo zone zero youth young yellow year wrong write wrist world worth";
    for format in [
        FileLogFormat::Json,
        FileLogFormat::Compact,
        FileLogFormat::Logfmt,
    ] {
        let first = file_bytes(
            format,
            &hostile("first pass phrase", words_a, "KEYONE", "basic"),
        );
        let second = file_bytes(
            format,
            &hostile("another secret entirely", words_b, "KEYTWO", "token"),
        );
        for (text, secrets) in [
            (
                &first,
                ["first pass", "abandon", "KEYONE", "basic", "field-secret"],
            ),
            (
                &second,
                [
                    "another secret",
                    "zoo zone",
                    "KEYTWO",
                    "token [",
                    "field-secret",
                ],
            ),
        ] {
            for secret in secrets {
                assert!(
                    !text.contains(secret),
                    "{format:?}: {secret} leaked: {text}"
                );
            }
            assert!(text.contains("[REDACTED]"), "{format:?}: {text}");
            for message in ["Peer said hello", "Relay answered", "Configured"] {
                assert!(text.contains(message), "{format:?}: {message}: {text}");
            }
            // The INFO custody resume keeps its sync correlation id in every
            // file format, compact (the default) included.
            let resume = text
                .lines()
                .find(|line| line.contains("held back for custody"))
                .unwrap_or_else(|| panic!("{format:?}: {text}"));
            let event = parse_line(resume).unwrap_or_else(|| panic!("{format:?}: {resume}"));
            assert_eq!(
                event.corr_id.as_deref(),
                Some("sync:7"),
                "{format:?}: {resume}"
            );
        }
        assert_eq!(normalized(&first), normalized(&second), "{format:?}");
    }
}

/// A secret field whose name escapes took a letter from, with another escape
/// beside the one that did, is masked by every live layout, the JSON file and
/// the flight recorder, and by the reader of a JSON line or value that holds
/// the name as it came: only the secret changing changes nothing anywhere.
#[test]
fn a_secret_name_escapes_took_letters_from_is_masked_everywhere() {
    let live = |secret: &str| {
        let mut written = String::new();
        for format in [
            LogFormat::Pretty,
            LogFormat::Json,
            LogFormat::Compact,
            LogFormat::Logfmt,
        ] {
            let dir =
                tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
            let console = Buffer::default();
            let config = LogConfig {
                filter: FilterDefaults::Level(Level::DEBUG),
                format,
                dir: Some(dir.path().to_path_buf()),
                file_format: FileLogFormat::Json,
                chain: Subsystem::Node,
                ..LogConfig::default()
            };
            let writer = console.clone();
            let (dispatch, guards) = LoggingBuilder::new(&config)
                .console(ConsoleSink {
                    writer: BoxMakeWriter::new(move || writer.clone()),
                    is_terminal: false,
                })
                .env_lookup(|_| None)
                .build()
                .into_dispatch();
            dispatcher::with_default(&dispatch, || {
                let span = tracing::info_span!(
                    target: "ethlambda_p2p",
                    "login",
                    "\x1b[p\x1b[0massword" = secret
                );
                let _entered = span.enter();
                tracing::warn!(
                    target: "ethlambda_p2p",
                    { "\x1b[p\x1b[0massword" = secret, "pass\x1b[word" = secret },
                    "Login refused"
                );
                tracing::debug!(target: "ethlambda_p2p", "Inside the login span");
            });
            let recorder = guards.flight_recorder().expect("a flight recorder").clone();
            drop(guards);
            let snapshot = recorder.snapshot();
            let recorded = snapshot
                .events
                .iter()
                .find(|event| event.message == "Login refused")
                .expect("recorded");
            let sinks = [
                String::from_utf8(console.0.lock().unwrap().clone()).unwrap(),
                read_logs(dir.path()),
                serde_json::to_string(&**recorded).unwrap(),
            ];
            for sink in &sinks {
                assert!(!sink.contains(secret), "{format}: {sink}");
                assert!(sink.contains("[REDACTED]"), "{format}: {sink}");
            }
            written.extend(sinks.iter().map(|sink| normalized(sink)));
        }
        written
    };
    // The two runs may straddle UTC midnight, so they may open on different
    // days' date rows.
    assert_eq!(
        without_pretty_times("── 2026-12-16 UTC ──\n23:59:59.999Z WARN x\n"),
        without_pretty_times("── 2026-12-17 UTC ──\n00:00:00.000Z WARN x\n")
    );
    assert_eq!(
        without_pretty_times("-- 2026-12-16 UTC --\nx\n"),
        without_pretty_times("x\n-- 2026-12-17 UTC --\n")
    );
    assert_eq!(
        without_pretty_times(&live("hunter2")),
        without_pretty_times(&live("swordfish"))
    );

    let offline = |secret: &str| {
        let fields = serde_json::json!({
            "\u{1b}[p\u{1b}[0massword": secret,
            "pass\u{1b}[word": [secret],
            "nested": {"\u{1b}[p\u{1b}[0massword": {"value": secret}},
            "graffiti": {"pass\u{1b}[word": secret},
        });
        let line = serde_json::json!({
            "timestamp": "2026-12-11T14:10:14.119Z",
            "level": "WARN",
            "message": "Login refused",
            "fields": fields,
        });
        let event = parse_line(&line.to_string()).expect("an event");
        let quarantined = ethlambda_logging::log_parser::quarantine_value(&fields);
        let cleaned = ethlambda_logging::log_parser::clean_json(&line);
        format!("{event:?}\n{quarantined}\n{cleaned}")
    };
    let first = offline("hunter2");
    assert!(!first.contains("hunter2"), "{first}");
    assert!(first.contains("[REDACTED]"), "{first}");
    assert_eq!(first, offline("swordfish"));
}

/// A span's text with a control character inside a secret's name
/// (`pass\x07word=`) reaches neither the console nor the log file, in any
/// file format, at DEBUG or TRACE: the file layer formats span fields under
/// a type of its own, and cleans them as the console's does.
#[test]
fn a_control_split_secret_in_a_span_s_text_reaches_no_sink() {
    for file_format in [
        FileLogFormat::Json,
        FileLogFormat::Compact,
        FileLogFormat::Logfmt,
    ] {
        let dir = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
        let console = Buffer::default();
        let config = LogConfig {
            filter: FilterDefaults::Level(Level::TRACE),
            format: LogFormat::Pretty,
            dir: Some(dir.path().to_path_buf()),
            file_format,
            chain: Subsystem::Node,
            ..LogConfig::default()
        };
        let writer = console.clone();
        let (dispatch, guards) = LoggingBuilder::new(&config)
            .console(ConsoleSink {
                writer: BoxMakeWriter::new(move || writer.clone()),
                is_terminal: false,
            })
            .env_lookup(|_| None)
            .build()
            .into_dispatch();
        dispatcher::with_default(&dispatch, || {
            let span = tracing::info_span!(
                target: "ethlambda_p2p",
                "call",
                detail = "pass\x07word=sample",
                later = tracing::field::Empty
            );
            span.record("later", "pass\x07word=sample");
            let _entered = span.enter();
            tracing::debug!(target: "ethlambda_p2p", "Inside the call span");
            tracing::trace!(target: "ethlambda_p2p", "Deeper in the call span");
        });
        drop(guards);
        let file = read_logs(dir.path());
        let sinks = [
            String::from_utf8(console.0.lock().unwrap().clone()).unwrap(),
            file.clone(),
        ];
        for sink in &sinks {
            assert!(!sink.contains("sample"), "{file_format:?}: {sink}");
        }
        assert!(
            file.contains("Deeper in the call span"),
            "{file_format:?}: {file}"
        );
        assert_eq!(
            file.matches("password=[REDACTED]").count(),
            4,
            "{file_format:?}: {file}"
        );
    }
}

/// Log files are read in the order the writer wrote them, by run and then by
/// segment, numbers compared as numbers: a run's first file (no number)
/// before its `.1`, `.2` before `.10`, and an earlier run before a later
/// one. A run that rotates past UTC midnight starts a numbered segment, so
/// neither the names nor the directory's order can put its lines out of
/// order.
#[test]
fn log_files_are_read_in_the_order_they_were_written() {
    use ethlambda_logging::writer::segment_file_name;

    let dir = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
    let names: Vec<String> = (0..12)
        .map(|sequence| segment_file_name("beacon", 1_700_000_000, sequence))
        .chain((0..3).map(|sequence| segment_file_name("beacon", 1_700_000_500, sequence)))
        .collect();
    // Created newest first, so the order of creation does not sort them either.
    for (index, name) in names.iter().enumerate().rev() {
        fs::write(dir.path().join(name), format!("{index}\n")).unwrap();
    }
    let in_order: String = (0..names.len()).map(|index| format!("{index}\n")).collect();
    assert_eq!(read_logs(dir.path()), in_order);
}
