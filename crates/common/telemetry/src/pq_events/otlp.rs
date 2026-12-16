//! OTLP Logs v1 protobuf codec, HTTP/protobuf + gRPC HTTP/2 exporters, and
//! bounded async batch worker (`eth.telemetry/0.6`, registry `0.19.0`).
//!
//! Built directly on `prost` + `reqwest` + `hyper`/`hyper-rustls` so that:
//! 1. No `opentelemetry-sdk` or `tonic` crate graph is added to `Cargo.lock`.
//! 2. `ExportLogsPartialSuccess.rejected_log_records` is observed directly for
//!    exporter-health accounting (`spec/exporter-health.md`).

use std::collections::BTreeMap;
use std::io::Write as _;
use std::sync::{
    Arc, Weak,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use flate2::{Compression, write::GzEncoder};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Uri,
    header::{CONTENT_TYPE, TE},
};
use http_body_util::{BodyExt as _, Full};
use hyper_rustls::HttpsConnector;
use hyper_util::{
    client::legacy::{Client as HyperClient, connect::HttpConnector},
    rt::TokioExecutor,
};
use prost::Message;
use rustls::pki_types::{PrivateKeyDer, pem::PemObject as _};
use serde_json::Value;
use tokio::sync::{Notify, mpsc, watch};

use super::{
    Config, Event, HeldContext, INSTRUMENTATION_SCOPE, Mode, Profile, REGISTRY_VERSION, Record,
    SCHEMA_VERSION,
    health::{DropReason, Health},
    settings::{ExportSettings, Protocol, certificates},
};

const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const PROTOBUF_CONTENT_TYPE: &str = "application/x-protobuf";
const GRPC_CONTENT_TYPE: &str = "application/grpc+proto";
/// What every gRPC answer's content type starts with.
const GRPC_MEDIA_TYPE: &str = "application/grpc";
const GRPC_EXPORT_PATH: &str = "/opentelemetry.proto.collector.logs.v1.LogsService/Export";
const SEVERITY_NUMBER_INFO: i32 = 9;
const SEVERITY_NUMBER_ERROR: i32 = 17;

// ---------------------------------------------------------------------------
// OTLP Logs v1 Protobuf Wire Types (`opentelemetry.proto.*`)
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Message)]
pub struct ExportLogsServiceRequest {
    #[prost(message, repeated, tag = "1")]
    pub resource_logs: Vec<ResourceLogs>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ExportLogsServiceResponse {
    #[prost(message, optional, tag = "1")]
    pub partial_success: Option<ExportLogsPartialSuccess>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ExportLogsPartialSuccess {
    #[prost(int64, tag = "1")]
    pub rejected_log_records: i64,
    #[prost(string, tag = "2")]
    pub error_message: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ResourceLogs {
    #[prost(message, optional, tag = "1")]
    pub resource: Option<Resource>,
    #[prost(message, repeated, tag = "2")]
    pub scope_logs: Vec<ScopeLogs>,
    #[prost(string, tag = "3")]
    pub schema_url: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct Resource {
    #[prost(message, repeated, tag = "1")]
    pub attributes: Vec<KeyValue>,
    #[prost(uint32, tag = "2")]
    pub dropped_attributes_count: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct ScopeLogs {
    #[prost(message, optional, tag = "1")]
    pub scope: Option<InstrumentationScope>,
    #[prost(message, repeated, tag = "2")]
    pub log_records: Vec<LogRecord>,
    #[prost(string, tag = "3")]
    pub schema_url: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct InstrumentationScope {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub version: String,
    #[prost(message, repeated, tag = "3")]
    pub attributes: Vec<KeyValue>,
    #[prost(uint32, tag = "4")]
    pub dropped_attributes_count: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct LogRecord {
    #[prost(fixed64, tag = "1")]
    pub time_unix_nano: u64,
    #[prost(int32, tag = "2")]
    pub severity_number: i32,
    #[prost(string, tag = "3")]
    pub severity_text: String,
    #[prost(message, optional, tag = "5")]
    pub body: Option<AnyValue>,
    #[prost(message, repeated, tag = "6")]
    pub attributes: Vec<KeyValue>,
    #[prost(uint32, tag = "7")]
    pub dropped_attributes_count: u32,
    #[prost(fixed32, tag = "8")]
    pub flags: u32,
    #[prost(bytes = "vec", tag = "9")]
    pub trace_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "10")]
    pub span_id: Vec<u8>,
    #[prost(fixed64, tag = "11")]
    pub observed_time_unix_nano: u64,
    #[prost(string, tag = "12")]
    pub event_name: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct KeyValue {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(message, optional, tag = "2")]
    pub value: Option<AnyValue>,
}

#[derive(Clone, PartialEq, Message)]
pub struct AnyValue {
    #[prost(oneof = "any_value::Value", tags = "1, 2, 3, 4, 5, 6, 7")]
    pub value: Option<any_value::Value>,
}

pub mod any_value {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Value {
        #[prost(string, tag = "1")]
        StringValue(String),
        #[prost(bool, tag = "2")]
        BoolValue(bool),
        #[prost(int64, tag = "3")]
        IntValue(i64),
        #[prost(double, tag = "4")]
        DoubleValue(f64),
        #[prost(message, tag = "5")]
        ArrayValue(super::ArrayValue),
        #[prost(message, tag = "6")]
        KvlistValue(super::KeyValueList),
        #[prost(bytes, tag = "7")]
        BytesValue(Vec<u8>),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct ArrayValue {
    #[prost(message, repeated, tag = "1")]
    pub values: Vec<AnyValue>,
}

#[derive(Clone, PartialEq, Message)]
pub struct KeyValueList {
    #[prost(message, repeated, tag = "1")]
    pub values: Vec<KeyValue>,
}

// ---------------------------------------------------------------------------
// Canonical Record <-> OTLP Mapping (`eth.telemetry/0.6`)
// ---------------------------------------------------------------------------

fn string_kv(key: impl Into<String>, value: impl Into<String>) -> KeyValue {
    KeyValue {
        key: key.into(),
        value: Some(AnyValue {
            value: Some(any_value::Value::StringValue(value.into())),
        }),
    }
}

fn int_kv(key: impl Into<String>, value: i64) -> KeyValue {
    KeyValue {
        key: key.into(),
        value: Some(AnyValue {
            value: Some(any_value::Value::IntValue(value)),
        }),
    }
}

pub(crate) fn json_to_any_value(value: &Value) -> AnyValue {
    let v = match value {
        Value::String(s) => any_value::Value::StringValue(s.clone()),
        Value::Bool(b) => any_value::Value::BoolValue(*b),
        Value::Number(n) => any_value::Value::IntValue(n.as_i64().unwrap_or_default()),
        Value::Array(items) => any_value::Value::ArrayValue(ArrayValue {
            values: items.iter().map(json_to_any_value).collect(),
        }),
        Value::Object(map) => any_value::Value::KvlistValue(KeyValueList {
            values: map
                .iter()
                .map(|(k, val)| KeyValue {
                    key: k.clone(),
                    value: Some(json_to_any_value(val)),
                })
                .collect(),
        }),
        Value::Null => any_value::Value::StringValue("invalid-null".into()),
    };
    AnyValue { value: Some(v) }
}

pub(crate) fn any_value_to_json(any: &AnyValue) -> Result<Value, String> {
    match any.value.as_ref().ok_or("empty AnyValue")? {
        any_value::Value::StringValue(s) => Ok(Value::String(s.clone())),
        any_value::Value::BoolValue(b) => Ok(Value::Bool(*b)),
        any_value::Value::IntValue(i) => Ok(Value::Number((*i).into())),
        any_value::Value::ArrayValue(arr) => {
            let mut items = Vec::with_capacity(arr.values.len());
            for item in &arr.values {
                items.push(any_value_to_json(item)?);
            }
            Ok(Value::Array(items))
        }
        any_value::Value::KvlistValue(kvlist) => {
            let mut map = serde_json::Map::with_capacity(kvlist.values.len());
            for kv in &kvlist.values {
                let val = kv.value.as_ref().ok_or("missing map value")?;
                if map
                    .insert(kv.key.clone(), any_value_to_json(val)?)
                    .is_some()
                {
                    return Err(format!("duplicate nested key {}", kv.key));
                }
            }
            Ok(Value::Object(map))
        }
        any_value::Value::DoubleValue(_) | any_value::Value::BytesValue(_) => {
            Err("unsupported double/bytes AnyValue in a measurement record".into())
        }
    }
}

/// The payload prefixes of every registered measurement family, this
/// process's or not: an attribute under another family's prefix is refused on
/// intake.
const FAMILY_PREFIXES: [&str; 3] = ["eth.cl.", "eth.orbit.", "pq."];

/// The records of `event_name` whose failure outcome is exported as
/// `error.type`: `(scope, field, failing outcomes, reason field)`, the scope
/// `None` for the payload itself (`tools/otlp.py`, `FAILURES`).
type FailureRule = (
    Option<&'static str>,
    &'static str,
    &'static [&'static str],
    &'static str,
);

const PROCESSING_FAILURES: &[&str] = &["rejected", "error", "dropped", "decode_error"];

fn failure_rules(event_name: &str) -> &'static [FailureRule] {
    match event_name {
        "eth.orbit.duty_completed" => {
            &[(None, "outcome", &["failed", "missed_deadline"], "reason")]
        }
        "eth.orbit.proposal_attempt" => &[(None, "outcome", &["failed"], "reason")],
        "eth.orbit.block_verification" => &[(None, "outcome", &["invalid", "failed"], "reason")],
        "eth.cl.object_stage" => &[(None, "outcome", &["invalid", "error"], "reason")],
        "eth.cl.object_publication" => &[(Some("result"), "outcome", &["failed"], "reason")],
        "eth.cl.object_processed" => &[
            (None, "outcome", PROCESSING_FAILURES, "reason"),
            (Some("admission"), "outcome", &["rejected"], "reason"),
        ],
        _ => &[],
    }
}

/// The first matching failure of `record`, exported as `error.type` outside
/// its payload: the failure's reason, or its outcome when the reason is
/// `none` or absent (`tools/otlp.py`, `error_type`).
pub(crate) fn error_type(record: &Record) -> Option<&str> {
    let data = &record.data;
    for (scope, field, failures, reason_field) in failure_rules(&record.event_name) {
        let result = match scope {
            None => data,
            Some(scope) => data.get(*scope)?,
        };
        let Some(outcome) = result.get(*field).and_then(Value::as_str) else {
            continue;
        };
        if failures.contains(&outcome) {
            let reason = result
                .get(*reason_field)
                .and_then(Value::as_str)
                .filter(|reason| !reason.is_empty() && *reason != "none");
            return Some(reason.unwrap_or(outcome));
        }
    }
    None
}

/// Whether `record` reports a failure of this process's own work, which is
/// exported at severity `ERROR`: a failed proposal duty or construction, a
/// failed publication, a stage that failed on this node's side, or a
/// verification whose execution failed. An object judged invalid stays at
/// `INFO`: the fault is its sender's.
fn is_local_failure(record: &Record) -> bool {
    fn outcome(value: &Value) -> Option<&str> {
        value.get("outcome").and_then(Value::as_str)
    }
    let data = &record.data;
    match record.event_name.as_str() {
        "eth.orbit.duty_completed" => matches!(outcome(data), Some("failed" | "missed_deadline")),
        "eth.orbit.proposal_attempt" | "eth.orbit.block_verification" => {
            outcome(data) == Some("failed")
        }
        "eth.cl.object_publication" => data
            .get("result")
            .is_some_and(|result| outcome(result) == Some("failed")),
        "eth.cl.object_stage" => {
            outcome(data) == Some("error")
                && data.get("reason").and_then(Value::as_str) != Some("invalid_object")
        }
        _ => false,
    }
}

pub(crate) fn build_resource(settings: &ExportSettings, process_id: &str) -> Resource {
    let mut attrs = settings.resources.clone();
    attrs.insert("eth.node.id".into(), settings.node_id.clone());
    attrs.insert("service.name".into(), settings.service_name.clone());
    attrs.insert("service.instance.id".into(), process_id.to_owned());
    Resource {
        attributes: attrs.into_iter().map(|(k, v)| string_kv(k, v)).collect(),
        dropped_attributes_count: 0,
    }
}

pub(crate) fn to_log_record(record: &Record, event: Event, observed_unix_nano: u64) -> LogRecord {
    let mut attributes = Vec::with_capacity(
        record
            .data
            .as_object()
            .map_or(5, |obj| obj.len().saturating_add(5)),
    );
    attributes.push(string_kv(
        "eth.telemetry.schema_version",
        &record.schema_version,
    ));
    attributes.push(string_kv("eth.telemetry.context_id", &record.context_id));
    attributes.push(string_kv("eth.telemetry.mode", record.mode.as_str()));
    attributes.push(int_kv(
        "eth.telemetry.event_seq",
        i64::try_from(record.event_seq).unwrap_or(i64::MAX),
    ));
    let prefix = event.prefix();
    if let Some(data) = record.data.as_object() {
        for (key, val) in data {
            attributes.push(KeyValue {
                key: format!("{prefix}{key}"),
                value: Some(json_to_any_value(val)),
            });
        }
    }
    if let Some(err) = error_type(record) {
        attributes.push(string_kv("error.type", err));
    }
    let severity_number = if is_local_failure(record) {
        SEVERITY_NUMBER_ERROR
    } else {
        SEVERITY_NUMBER_INFO
    };

    LogRecord {
        time_unix_nano: record.timestamp_unix_ns.parse::<u64>().unwrap_or_default(),
        severity_number,
        severity_text: String::new(),
        body: None,
        attributes,
        dropped_attributes_count: 0,
        flags: 0,
        trace_id: Vec::new(),
        span_id: Vec::new(),
        observed_time_unix_nano: observed_unix_nano,
        event_name: record.event_name.clone(),
    }
}

pub fn encode_records_request(
    resource: &Resource,
    records: &[LogRecord],
) -> ExportLogsServiceRequest {
    ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: Some(resource.clone()),
            scope_logs: vec![ScopeLogs {
                scope: Some(InstrumentationScope {
                    name: INSTRUMENTATION_SCOPE.into(),
                    version: REGISTRY_VERSION.into(),
                    attributes: Vec::new(),
                    dropped_attributes_count: 0,
                }),
                log_records: records.to_vec(),
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    }
}

/// [`decode_records_request`] of an encoded `ExportLogsServiceRequest` body.
pub fn decode_records_bytes(body: &[u8]) -> Result<Vec<Record>, String> {
    let request = ExportLogsServiceRequest::decode(body).map_err(|err| err.to_string())?;
    decode_records_request(&request)
}

/// Reconstruct canonical [`Record`]s from an OTLP `ExportLogsServiceRequest`
/// (used by the conformance and encode/decode tests).
pub fn decode_records_request(request: &ExportLogsServiceRequest) -> Result<Vec<Record>, String> {
    let mut out = Vec::new();
    for rl in &request.resource_logs {
        let res = rl.resource.as_ref().ok_or("missing Resource")?;
        let mut res_map = BTreeMap::new();
        for kv in &res.attributes {
            let val = kv
                .value
                .as_ref()
                .ok_or("missing resource attribute value")?;
            let any_value::Value::StringValue(s) =
                val.value.as_ref().ok_or("empty resource AnyValue")?
            else {
                continue;
            };
            if res_map.insert(kv.key.clone(), s.clone()).is_some() {
                return Err(format!("duplicate resource attribute {}", kv.key));
            }
        }
        let node_id = res_map
            .get("eth.node.id")
            .cloned()
            .ok_or("missing eth.node.id")?;
        let service_name = res_map
            .get("service.name")
            .cloned()
            .ok_or("missing service.name")?;
        let process_id = res_map
            .get("service.instance.id")
            .cloned()
            .ok_or("missing service.instance.id")?;

        for sl in &rl.scope_logs {
            for lr in &sl.log_records {
                if let Some(body) = &lr.body
                    && !matches!(body.value, Some(any_value::Value::StringValue(_)))
                {
                    return Err("structured LogRecord body is not valid in 0.6".into());
                }
                let event = Event::from_name(&lr.event_name)
                    .ok_or_else(|| format!("unregistered event {:?}", lr.event_name))?;
                let mut seen_keys = std::collections::HashSet::new();
                let mut schema_version = None;
                let mut context_id = None;
                let mut mode = None;
                let mut event_seq = None;
                let mut seen_error_type = None;
                let mut data = serde_json::Map::new();
                let prefix = event.prefix();
                for kv in &lr.attributes {
                    if !seen_keys.insert(kv.key.clone()) {
                        return Err(format!("duplicate attribute {}", kv.key));
                    }
                    let val = kv.value.as_ref().ok_or("missing attribute value")?;
                    match kv.key.as_str() {
                        "eth.telemetry.schema_version" => {
                            let Value::String(s) = any_value_to_json(val)? else {
                                return Err("schema_version must be string".into());
                            };
                            schema_version = Some(s);
                        }
                        "eth.telemetry.context_id" => {
                            let Value::String(s) = any_value_to_json(val)? else {
                                return Err("context_id must be string".into());
                            };
                            context_id = Some(s);
                        }
                        "eth.telemetry.mode" => {
                            let Value::String(s) = any_value_to_json(val)? else {
                                return Err("mode must be string".into());
                            };
                            mode = Some(match s.as_str() {
                                "production" => Mode::Production,
                                "experiment" => Mode::Experiment,
                                "replay" => Mode::Replay,
                                _ => return Err(format!("invalid mode {s}")),
                            });
                        }
                        "eth.telemetry.event_seq" => {
                            let Some(any_value::Value::IntValue(seq)) = val.value else {
                                return Err("event_seq must be int_value".into());
                            };
                            event_seq = Some(u64::try_from(seq).map_err(|_| "negative event_seq")?);
                        }
                        "error.type" => {
                            let Value::String(s) = any_value_to_json(val)? else {
                                return Err("error.type must be string".into());
                            };
                            seen_error_type = Some(s);
                        }
                        other => {
                            if let Some(field) = other.strip_prefix(prefix) {
                                data.insert(field.to_owned(), any_value_to_json(val)?);
                            } else if FAMILY_PREFIXES
                                .iter()
                                .any(|family| other.starts_with(family))
                            {
                                return Err(format!(
                                    "{other} is another family's payload on {}",
                                    lr.event_name
                                ));
                            }
                        }
                    }
                }
                let schema_version = schema_version.ok_or("missing schema_version")?;
                if schema_version != SCHEMA_VERSION {
                    return Err(format!("unsupported schema_version {schema_version}"));
                }
                let record = Record {
                    schema_version,
                    event_name: lr.event_name.clone(),
                    node_id: node_id.clone(),
                    service_name: service_name.clone(),
                    process_id: process_id.clone(),
                    event_seq: event_seq.ok_or("missing event_seq")?,
                    context_id: context_id.ok_or("missing context_id")?,
                    timestamp_unix_ns: lr.time_unix_nano.to_string(),
                    mode: mode.ok_or("missing mode")?,
                    data: Value::Object(data),
                };
                if seen_error_type.as_deref() != error_type(&record) {
                    return Err("error.type does not match failure outcome/reason".into());
                }
                out.push(record);
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// OTLP Exporters (`grpc` over HTTP/2 + `http/protobuf`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Full,
    Warning,
    Rejected(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExportError {
    Unavailable,
    Failed,
}

type GrpcHttpClient = HyperClient<HttpsConnector<HttpConnector>, Full<Bytes>>;

enum TransportClient {
    Grpc {
        client: Box<GrpcHttpClient>,
        uri: Uri,
        headers: HeaderMap,
        gzip: bool,
    },
    Http {
        client: reqwest::Client,
        headers: reqwest::header::HeaderMap,
        endpoint: String,
        gzip: bool,
    },
}

pub(crate) struct Exporter {
    client: TransportClient,
    resource: Resource,
    timeout: Duration,
}

impl Exporter {
    pub(crate) fn new(config: &Config, resource: Resource) -> Result<Self, String> {
        let settings = &config.settings;
        settings.validate_tls()?;
        let client = match settings.protocol {
            Protocol::Grpc => {
                let tls_config = build_rustls_config(settings)?;
                let https = hyper_rustls::HttpsConnectorBuilder::new()
                    .with_tls_config(tls_config)
                    .https_or_http()
                    .enable_http2()
                    .build();
                let client = HyperClient::builder(TokioExecutor::new())
                    .http2_only(true)
                    .build(https);
                let base = config.endpoint().trim_end_matches('/');
                let uri: Uri = format!("{base}{GRPC_EXPORT_PATH}")
                    .parse()
                    .map_err(|_| "invalid OTLP gRPC URI")?;
                let mut headers = HeaderMap::new();
                for (key, value) in &settings.headers {
                    headers.insert(
                        HeaderName::from_bytes(key.as_bytes())
                            .map_err(|_| "invalid OTLP header name")?,
                        HeaderValue::from_str(value).map_err(|_| "invalid OTLP header value")?,
                    );
                }
                headers.insert(CONTENT_TYPE, HeaderValue::from_static(GRPC_CONTENT_TYPE));
                headers.insert(TE, HeaderValue::from_static("trailers"));
                if settings.gzip {
                    headers.insert(
                        HeaderName::from_static("grpc-encoding"),
                        HeaderValue::from_static("gzip"),
                    );
                }
                TransportClient::Grpc {
                    client: Box::new(client),
                    uri,
                    headers,
                    gzip: settings.gzip,
                }
            }
            Protocol::HttpProtobuf => {
                let mut headers = reqwest::header::HeaderMap::new();
                for (key, value) in &settings.headers {
                    headers.insert(
                        reqwest::header::HeaderName::from_bytes(key.as_bytes())
                            .map_err(|_| "invalid OTLP header name")?,
                        reqwest::header::HeaderValue::from_str(value)
                            .map_err(|_| "invalid OTLP header value")?,
                    );
                }
                headers.insert(
                    reqwest::header::CONTENT_TYPE,
                    reqwest::header::HeaderValue::from_static(PROTOBUF_CONTENT_TYPE),
                );
                if settings.gzip {
                    headers.insert(
                        reqwest::header::CONTENT_ENCODING,
                        reqwest::header::HeaderValue::from_static("gzip"),
                    );
                }
                let mut builder = reqwest::Client::builder()
                    .timeout(config.export_timeout)
                    .redirect(reqwest::redirect::Policy::none());
                if let Some(pem) = &settings.certificate {
                    for certificate in certificates(pem, "CA certificate")? {
                        builder = builder.add_root_certificate(
                            reqwest::Certificate::from_der(&certificate)
                                .map_err(|_| "invalid OTLP CA certificate")?,
                        );
                    }
                }
                if let (Some(cert), Some(key)) =
                    (&settings.client_certificate, &settings.client_key)
                {
                    let mut pem = cert.clone();
                    pem.push(b'\n');
                    pem.extend(key);
                    builder = builder.identity(
                        reqwest::Identity::from_pem(&pem)
                            .map_err(|_| "invalid OTLP client identity")?,
                    );
                }
                TransportClient::Http {
                    client: builder
                        .build()
                        .map_err(|_| "failed to configure OTLP HTTP client")?,
                    headers,
                    endpoint: config.endpoint().to_owned(),
                    gzip: settings.gzip,
                }
            }
        };
        Ok(Self {
            client,
            resource,
            timeout: config.export_timeout,
        })
    }

    pub(crate) async fn export(&mut self, records: &[LogRecord]) -> Result<Outcome, ExportError> {
        let request = encode_records_request(&self.resource, records);
        let response = tokio::time::timeout(self.timeout, self.client.send(request))
            .await
            .map_err(|_| ExportError::Unavailable)??;
        let Some(partial) = response.partial_success else {
            return Ok(Outcome::Full);
        };
        let rejected =
            u64::try_from(partial.rejected_log_records).map_err(|_| ExportError::Failed)?;
        match rejected {
            0 if partial.error_message.is_empty() => Ok(Outcome::Full),
            0 => Ok(Outcome::Warning),
            count if count <= records.len() as u64 => Ok(Outcome::Rejected(count)),
            _ => Err(ExportError::Failed),
        }
    }
}

fn build_rustls_config(settings: &ExportSettings) -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(cert_pem) = &settings.certificate {
        for cert in certificates(cert_pem, "CA certificate")? {
            roots
                .add(cert)
                .map_err(|_| "invalid OTLP CA certificate DER")?;
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| "invalid TLS protocol configuration")?
        .with_root_certificates(roots);
    if let (Some(cert_pem), Some(key_pem)) = (&settings.client_certificate, &settings.client_key) {
        let certs = certificates(cert_pem, "client certificate")?;
        let key = PrivateKeyDer::from_pem_slice(key_pem)
            .map_err(|_| "invalid OTLP client private key PEM")?;
        builder
            .with_client_auth_cert(certs, key)
            .map_err(|_| "invalid OTLP client mTLS certificate/key pair".into())
    } else {
        Ok(builder.with_no_client_auth())
    }
}

fn gzip_bytes(raw: &[u8]) -> Result<Vec<u8>, ExportError> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(raw).map_err(|_| ExportError::Failed)?;
    encoder.finish().map_err(|_| ExportError::Failed)
}

fn encode_grpc_frame(payload: &[u8], gzip: bool) -> Result<Bytes, ExportError> {
    let body = if gzip {
        gzip_bytes(payload)?
    } else {
        payload.to_vec()
    };
    let len = u32::try_from(body.len()).map_err(|_| ExportError::Failed)?;
    let mut frame = Vec::with_capacity(5 + body.len());
    frame.push(u8::from(gzip));
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(Bytes::from(frame))
}

/// Whether an answer's content type is `media_type`, alone or with
/// parameters, in any case.
fn has_media_type(content_type: Option<&HeaderValue>, media_type: &str) -> bool {
    let Some(value) = content_type.and_then(|value| value.to_str().ok()) else {
        return false;
    };
    let essence = value.split(';').next().unwrap_or_default().trim();
    essence.eq_ignore_ascii_case(media_type)
}

/// Whether an answer is gRPC carrying protobuf: `application/grpc`, which
/// means protobuf, or `application/grpc+proto`. Any other message encoding
/// (`+json`, an empty one) cannot carry an `ExportLogsServiceResponse`, so it
/// acknowledges nothing.
fn is_grpc_protobuf(content_type: Option<&HeaderValue>) -> bool {
    has_media_type(content_type, GRPC_MEDIA_TYPE) || has_media_type(content_type, GRPC_CONTENT_TYPE)
}

/// A unary gRPC answer's message. Only an answer that is gRPC, ends in status
/// 0 and carries exactly one complete message acknowledges anything: an empty
/// body under status 0 says nothing about the records, so it is a failure.
fn decode_grpc_response(
    initial_headers: &HeaderMap,
    trailers: Option<&HeaderMap>,
    body: &[u8],
) -> Result<ExportLogsServiceResponse, ExportError> {
    if !is_grpc_protobuf(initial_headers.get(CONTENT_TYPE)) {
        return Err(ExportError::Failed);
    }
    let status_header = trailers
        .and_then(|t| t.get("grpc-status"))
        .or_else(|| initial_headers.get("grpc-status"));
    let code = match status_header {
        Some(val) => val
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
            .ok_or(ExportError::Failed)?,
        // An explicit HTTP 200 gRPC response without grpc-status is malformed per gRPC spec.
        None => return Err(ExportError::Failed),
    };
    match code {
        0 => {}
        // OTLP/gRPC's retryable codes: CANCELLED (1), DEADLINE_EXCEEDED (4),
        // ABORTED (10), OUT_OF_RANGE (11), UNAVAILABLE (14), DATA_LOSS (15).
        // RESOURCE_EXHAUSTED (8) is retryable only with a `RetryInfo` in the
        // status details, which this exporter does not read, so it is not
        // retried.
        1 | 4 | 10 | 11 | 14 | 15 => return Err(ExportError::Unavailable),
        _ => return Err(ExportError::Failed),
    }
    let Some((prefix, message)) = body.split_first_chunk::<5>() else {
        return Err(ExportError::Failed);
    };
    let [compressed, length @ ..] = *prefix;
    if compressed != 0 {
        // Request uses identity response encoding (`grpc-accept-encoding` not advertised as gzip).
        return Err(ExportError::Failed);
    }
    let length = u32::from_be_bytes(length) as usize;
    if message.len() != length || length > MAX_RESPONSE_BYTES {
        return Err(ExportError::Failed);
    }
    ExportLogsServiceResponse::decode(message).map_err(|_| ExportError::Failed)
}

impl TransportClient {
    async fn send(
        &mut self,
        request: ExportLogsServiceRequest,
    ) -> Result<ExportLogsServiceResponse, ExportError> {
        let encoded = request.encode_to_vec();
        match self {
            Self::Grpc {
                client,
                uri,
                headers,
                gzip,
            } => {
                let frame = encode_grpc_frame(&encoded, *gzip)?;
                let mut req = Request::builder()
                    .method(Method::POST)
                    .uri(uri.clone())
                    .body(Full::new(frame))
                    .map_err(|_| ExportError::Failed)?;
                *req.headers_mut() = headers.clone();

                let response = client
                    .request(req)
                    .await
                    .map_err(|_| ExportError::Unavailable)?;
                match response.status() {
                    http::StatusCode::OK => {}
                    http::StatusCode::TOO_MANY_REQUESTS
                    | http::StatusCode::BAD_GATEWAY
                    | http::StatusCode::SERVICE_UNAVAILABLE
                    | http::StatusCode::GATEWAY_TIMEOUT => return Err(ExportError::Unavailable),
                    _ => return Err(ExportError::Failed),
                }
                let initial_headers = response.headers().clone();
                // Read under the bound, so an oversized answer is refused as
                // it arrives rather than after it is held whole.
                // A transport error mid-body is retryable like one before
                // it; only an answer over the bound is a definite failure.
                let collected =
                    http_body_util::Limited::new(response.into_body(), MAX_RESPONSE_BYTES + 5)
                        .collect()
                        .await
                        .map_err(|error| {
                            if error.is::<http_body_util::LengthLimitError>() {
                                ExportError::Failed
                            } else {
                                ExportError::Unavailable
                            }
                        })?;
                let trailers = collected.trailers().cloned();
                let bytes = collected.to_bytes();
                decode_grpc_response(&initial_headers, trailers.as_ref(), &bytes)
            }
            Self::Http {
                client,
                headers,
                endpoint,
                gzip,
            } => {
                let body = if *gzip {
                    gzip_bytes(&encoded)?
                } else {
                    encoded
                };
                let mut response = client
                    .post(endpoint.as_str())
                    .headers(headers.clone())
                    .body(body)
                    .send()
                    .await
                    .map_err(|_| ExportError::Unavailable)?;
                match response.status() {
                    reqwest::StatusCode::OK => {}
                    reqwest::StatusCode::TOO_MANY_REQUESTS
                    | reqwest::StatusCode::BAD_GATEWAY
                    | reqwest::StatusCode::SERVICE_UNAVAILABLE
                    | reqwest::StatusCode::GATEWAY_TIMEOUT => return Err(ExportError::Unavailable),
                    _ => return Err(ExportError::Failed),
                }
                // An empty body is a full acknowledgement only as protobuf:
                // whatever else answered 200 here is not an OTLP receiver.
                let content_type = response.headers().get(reqwest::header::CONTENT_TYPE);
                if !has_media_type(content_type, PROTOBUF_CONTENT_TYPE) {
                    return Err(ExportError::Failed);
                }
                let mut buf = Vec::new();
                while let Some(chunk) = response.chunk().await.map_err(|error| {
                    if error.is_timeout() {
                        ExportError::Unavailable
                    } else {
                        ExportError::Failed
                    }
                })? {
                    if chunk.len() > MAX_RESPONSE_BYTES.saturating_sub(buf.len()) {
                        return Err(ExportError::Failed);
                    }
                    buf.extend_from_slice(&chunk);
                }
                ExportLogsServiceResponse::decode(buf.as_slice()).map_err(|_| ExportError::Failed)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Bounded Async Batch Worker
// ---------------------------------------------------------------------------

/// What the recorder queues for the exporter.
pub(crate) enum Queued {
    Context(ContextEntry),
    Record(RecordEntry),
}

/// A context to announce, ahead of the first record that refers to it.
pub(crate) struct ContextEntry {
    /// Its position in the recorder's contexts.
    pub(crate) context: usize,
    /// The context as the recorder holds it: gone once a schedule change
    /// reclaimed it.
    pub(crate) held: Weak<HeldContext>,
    pub(crate) profile: Profile,
    pub(crate) log: LogRecord,
}

pub(crate) struct RecordEntry {
    pub(crate) event: Event,
    /// The context the record refers to.
    pub(crate) context: usize,
    /// That context, held while the record is queued or batched, so the
    /// exporter does not forget a context a schedule change reclaimed while
    /// a record that needs it is still on its way. Only its drop is used.
    pub(crate) _held: Arc<HeldContext>,
    pub(crate) log: LogRecord,
}

#[derive(Default)]
enum ContextAttempt {
    #[default]
    Initial,
    OnData,
    Complete,
}

/// One announced context and what the collector has said about it.
struct ContextExport {
    context: usize,
    held: Weak<HeldContext>,
    profile: Profile,
    log: LogRecord,
    attempt: ContextAttempt,
    /// The collector acknowledged the context.
    acknowledged: bool,
    /// The context is settled without an acknowledgement: a valid partial
    /// response rejected it, and its terminal drop is already counted.
    rejected: bool,
}

impl ContextExport {
    fn new(entry: ContextEntry) -> Self {
        Self {
            context: entry.context,
            held: entry.held,
            profile: entry.profile,
            log: entry.log,
            attempt: ContextAttempt::Initial,
            acknowledged: false,
            rejected: false,
        }
    }

    fn event(&self) -> Event {
        self.profile.context_event()
    }
}

pub(crate) fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or_default()
}

/// Retries of a call that failed retryably (`ExportError::Unavailable`: no
/// connection, a timeout, a transport error, gRPC `CANCELLED`/
/// `DEADLINE_EXCEEDED`/`ABORTED`/`OUT_OF_RANGE`/`UNAVAILABLE`/`DATA_LOSS`,
/// HTTP 429/502/503/504), each after [`RETRY_BACKOFF`] doubled per retry. A
/// valid partial response is never retried.
const RETRIES: u32 = 2;
const RETRY_BACKOFF: Duration = Duration::from_millis(250);

/// One request's fate.
enum Sent {
    Done(Result<Outcome, ExportError>),
    /// The shutdown deadline passed first.
    Deadline,
}

/// When the exporter must stop: `None` until [`super::Recorder::shutdown`]
/// sets it.
type Deadline = watch::Receiver<Option<tokio::time::Instant>>;

/// Resolves once the shutdown deadline is set and has passed; never, while
/// none is set.
async fn deadline_passed(deadline: &mut Deadline) {
    loop {
        let current = *deadline.borrow_and_update();
        if let Some(at) = current {
            tokio::time::sleep_until(at).await;
            return;
        }
        if deadline.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Whether the shutdown deadline is set and has passed.
fn past_deadline(deadline: &Deadline) -> bool {
    deadline
        .borrow()
        .is_some_and(|at| tokio::time::Instant::now() >= at)
}

/// Export `records`, retrying a retryable failure within [`RETRIES`], every
/// call and every pause before a retry raced against the shutdown
/// `deadline`, whether this is the drain or a flush that was already running
/// when shutdown came. A call the deadline cuts off is a failed call. Every
/// failed call but the last is counted here; the caller counts the last.
async fn send(
    exporter: &mut Exporter,
    records: &[LogRecord],
    health: &Health,
    deadline: &mut Deadline,
) -> Sent {
    if past_deadline(deadline) {
        return Sent::Deadline;
    }
    let mut attempt = 0;
    loop {
        let result = tokio::select! {
            result = exporter.export(records) => result,
            () = deadline_passed(deadline) => {
                health.export_error();
                return Sent::Deadline;
            }
        };
        match result {
            Err(ExportError::Unavailable) if attempt < RETRIES => {
                health.export_error();
                let pause = RETRY_BACKOFF * 2u32.pow(attempt);
                tokio::select! {
                    () = tokio::time::sleep(pause) => {}
                    () = deadline_passed(deadline) => return Sent::Deadline,
                }
                attempt += 1;
            }
            result => return Sent::Done(result),
        }
    }
}

/// Export the contexts still due and `batch`'s records, one request per
/// context and event (the context they need, and what a rejection is
/// attributed to). Returns `false` when the shutdown `deadline` passed,
/// every record not yet exported then counted as a shutdown drop.
async fn flush(
    exporter: &mut Exporter,
    contexts: &mut Vec<ContextExport>,
    batch: &mut Vec<RecordEntry>,
    health: &Health,
    deadline: &mut Deadline,
) -> bool {
    let initial = contexts
        .iter()
        .any(|context| matches!(context.attempt, ContextAttempt::Initial));
    if batch.is_empty() && !initial {
        forget_reclaimed(contexts, health);
        return true;
    }

    let mut groups: BTreeMap<(usize, usize), Vec<LogRecord>> = BTreeMap::new();
    for entry in batch.drain(..) {
        let group = groups.entry((entry.context, entry.event.index()));
        group.or_default().push(entry.log);
    }

    // A context goes out at the first flush after it is announced, and again
    // before a later batch of its own records once an export failed: a
    // definite failure of a request of its own, or any retryable one, which
    // may mean a new connection to a collector that never saw it. A valid
    // partial response settles it: the specification forbids retrying that
    // request, so it is not sent again for the response itself, and never
    // holds its records back.
    let mut transport_down = false;
    let mut out_of_time = false;
    let mut unavailable: Vec<usize> = Vec::new();
    for context in contexts.iter_mut() {
        let index = context.context;
        let has_data = groups.keys().any(|(context, _)| *context == index);
        let due = match context.attempt {
            ContextAttempt::Initial => true,
            ContextAttempt::OnData => has_data,
            ContextAttempt::Complete => false,
        };
        if !due {
            continue;
        }
        let available = if transport_down || out_of_time {
            false
        } else {
            let sent = send(
                exporter,
                std::slice::from_ref(&context.log),
                health,
                deadline,
            )
            .await;
            let Sent::Done(result) = sent else {
                out_of_time = true;
                break;
            };
            match result {
                Ok(outcome @ (Outcome::Full | Outcome::Warning)) => {
                    if matches!(outcome, Outcome::Warning) {
                        health.export_warning();
                    }
                    context.attempt = ContextAttempt::Complete;
                    if !context.acknowledged && !context.rejected {
                        health.unconfirmed(context.event(), 1);
                    }
                    context.acknowledged = true;
                    true
                }
                Ok(Outcome::Rejected(count)) => {
                    health.export_rejected(context.event(), count);
                    if !context.acknowledged && !context.rejected {
                        health.dropped(context.event(), DropReason::ExportRejected, 1);
                    }
                    context.rejected = true;
                    context.attempt = ContextAttempt::Complete;
                    true
                }
                Err(error) => {
                    health.export_error();
                    context.attempt = ContextAttempt::OnData;
                    if matches!(error, ExportError::Failed) {
                        context.acknowledged || context.rejected
                    } else {
                        transport_down = true;
                        false
                    }
                }
            }
        };
        if !available {
            unavailable.push(index);
        }
    }

    for ((index, event), group) in &groups {
        let event = Event::ALL[*event];
        let count = group.len() as u64;
        if out_of_time {
            health.dropped(event, DropReason::Shutdown, count);
            continue;
        }
        if transport_down || unavailable.contains(index) {
            health.dropped(event, DropReason::ExportFailed, count);
            continue;
        }
        let Sent::Done(result) = send(exporter, group, health, deadline).await else {
            out_of_time = true;
            health.dropped(event, DropReason::Shutdown, count);
            continue;
        };
        match result {
            Ok(Outcome::Full) => health.unconfirmed(event, count),
            Ok(Outcome::Warning) => {
                health.export_warning();
                health.unconfirmed(event, count);
            }
            Ok(Outcome::Rejected(rejected)) => {
                health.export_rejected(event, rejected);
                health.dropped(event, DropReason::ExportRejected, rejected);
                health.unconfirmed(event, count.saturating_sub(rejected));
            }
            Err(error) => {
                health.export_error();
                health.dropped(event, DropReason::ExportFailed, count);
                transport_down = matches!(error, ExportError::Unavailable);
                // Announce these records' context again before its next ones:
                // the collector may not have kept it.
                for context in contexts.iter_mut() {
                    if context.context == *index {
                        context.attempt = ContextAttempt::OnData;
                    }
                }
            }
        }
    }
    // A retryable failure is the transport's, shared by every context: the
    // next connection may reach a collector that holds no context at all.
    if transport_down {
        for context in contexts.iter_mut() {
            if matches!(context.attempt, ContextAttempt::Complete) {
                context.attempt = ContextAttempt::OnData;
            }
        }
    }
    forget_reclaimed(contexts, health);
    !out_of_time
}

/// Forget each context the recorder reclaimed once it was sent at least
/// once, so a long-lived process does not re-announce, or hold, every
/// context it ever had. A queued or batched record holds its context, so
/// one is forgotten only once every record that refers to it has drained.
/// One the collector never confirmed is counted as dropped.
fn forget_reclaimed(contexts: &mut Vec<ContextExport>, health: &Health) {
    contexts.retain(|context| {
        let reclaimed =
            context.held.strong_count() == 0 && !matches!(context.attempt, ContextAttempt::Initial);
        if reclaimed && !context.acknowledged && !context.rejected {
            health.dropped(context.event(), DropReason::ExportFailed, 1);
        }
        !reclaimed
    });
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run(
    mut exporter: Exporter,
    config: Config,
    mut receiver: mpsc::Receiver<Queued>,
    contexts: Vec<ContextEntry>,
    health: Arc<Health>,
    stop: Arc<Notify>,
    finished: Arc<Notify>,
    done: Arc<AtomicBool>,
    mut deadline: Deadline,
) {
    let mut batch = Vec::with_capacity(config.batch_size);
    let mut contexts: Vec<ContextExport> = contexts.into_iter().map(ContextExport::new).collect();
    let mut interval = tokio::time::interval(config.flush_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = stop.notified() => {
                receiver.close();
                break;
            }
            entry = receiver.recv() => match entry {
                Some(Queued::Context(entry)) => contexts.push(ContextExport::new(entry)),
                Some(Queued::Record(entry)) => {
                    batch.push(entry);
                    if batch.len() >= config.batch_size {
                        flush(&mut exporter, &mut contexts, &mut batch, &health, &mut deadline).await;
                    }
                }
                None => break,
            },
            _ = interval.tick() => {
                flush(&mut exporter, &mut contexts, &mut batch, &health, &mut deadline).await;
            }
        }
    }

    // The drain: everything the producers queued before stopping, within the
    // deadline `Recorder::shutdown` set. What the deadline cuts off is
    // counted as a shutdown drop, never left uncounted.
    let mut in_time = !past_deadline(&deadline);
    while let Some(entry) = receiver.recv().await {
        let entry = match entry {
            Queued::Context(entry) => {
                contexts.push(ContextExport::new(entry));
                continue;
            }
            Queued::Record(entry) => entry,
        };
        if !in_time {
            health.dropped(entry.event, DropReason::Shutdown, 1);
            continue;
        }
        batch.push(entry);
        if batch.len() >= config.batch_size {
            in_time = flush(
                &mut exporter,
                &mut contexts,
                &mut batch,
                &health,
                &mut deadline,
            )
            .await;
        }
    }
    // The final flush, the contexts included if shutdown came before the
    // first tick.
    if in_time {
        flush(
            &mut exporter,
            &mut contexts,
            &mut batch,
            &health,
            &mut deadline,
        )
        .await;
    } else {
        for entry in batch.drain(..) {
            health.dropped(entry.event, DropReason::Shutdown, 1);
        }
    }
    for context in &contexts {
        if !context.acknowledged && !context.rejected {
            health.dropped(context.event(), DropReason::Shutdown, 1);
        }
    }
    done.store(true, Ordering::Release);
    finished.notify_waiters();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An answer as `decode_grpc_response` reads it, with its content type.
    fn answer(
        content_type: Option<&'static str>,
        code: i32,
        body: &[u8],
    ) -> Result<ExportLogsServiceResponse, ExportError> {
        let mut headers = HeaderMap::new();
        headers.insert("grpc-status", HeaderValue::from(code));
        if let Some(content_type) = content_type {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
        }
        decode_grpc_response(&headers, None, body)
    }

    fn frame(message: &[u8]) -> Bytes {
        encode_grpc_frame(message, false).unwrap()
    }

    #[test]
    fn only_otlps_retryable_grpc_codes_are_retried() {
        let status = |code| answer(Some("application/grpc"), code, &[]).unwrap_err();
        for code in [1, 4, 10, 11, 14, 15] {
            assert_eq!(status(code), ExportError::Unavailable, "{code}");
        }
        // RESOURCE_EXHAUSTED needs a `RetryInfo` this exporter does not read.
        for code in [2, 3, 5, 6, 7, 8, 9, 12, 13, 16] {
            assert_eq!(status(code), ExportError::Failed, "{code}");
        }
    }

    /// Status 0 acknowledges with one complete message of a gRPC answer, and
    /// with nothing else.
    #[test]
    fn a_grpc_acknowledgement_is_one_whole_message() {
        let empty = frame(&[]);
        for content_type in [
            "application/grpc",
            "application/grpc+proto",
            "application/grpc; charset=utf-8",
            "Application/GRPC+Proto; charset=utf-8",
        ] {
            let acknowledged = answer(Some(content_type), 0, &empty).unwrap();
            assert_eq!(acknowledged, ExportLogsServiceResponse::default());
        }
        // Another message encoding, or none after the `+`, is not protobuf:
        // a failure of the protocol, which acknowledges no batch.
        for content_type in [
            None,
            Some("application/x-protobuf"),
            Some("application/grpc-web"),
            Some("application/grpc+json"),
            Some("application/grpc+"),
            Some("application/grpc+json; charset=utf-8"),
            Some("application/grpc+protobuf"),
            Some("text/html"),
        ] {
            assert_eq!(
                answer(content_type, 0, &empty),
                Err(ExportError::Failed),
                "{content_type:?}"
            );
        }
        let two: Vec<u8> = [empty.as_ref(), empty.as_ref()].concat();
        let mut compressed = empty.to_vec();
        compressed[0] = 1;
        for body in [
            &[][..],
            &empty[..4],
            &two,
            &compressed,
            &[0, 0, 0, 0, 9],
            &frame(&[0xff]),
        ] {
            assert_eq!(
                answer(Some("application/grpc"), 0, body),
                Err(ExportError::Failed),
                "{body:?}"
            );
        }
    }

    #[test]
    fn an_http_acknowledgement_is_protobuf() {
        let is = |value: &'static str| {
            has_media_type(
                Some(&HeaderValue::from_static(value)),
                PROTOBUF_CONTENT_TYPE,
            )
        };
        assert!(is("application/x-protobuf"));
        assert!(is("Application/X-Protobuf; charset=utf-8"));
        for other in [
            "application/json",
            "text/html",
            "application/x-protobuf+x",
            "",
        ] {
            assert!(!is(other), "{other:?}");
        }
        assert!(!has_media_type(None, PROTOBUF_CONTENT_TYPE));
    }

    /// A context whose first export failed, reclaimed by a schedule change
    /// while a record that refers to it is still queued, stays due for that
    /// record: the exporter forgets it, and counts it dropped, only once the
    /// record drained.
    #[test]
    fn a_reclaimed_context_outlives_its_queued_records() {
        let held = Arc::new(HeldContext {
            context: crate::pq_events::Context::new(Profile::Orbit, "orbit", Value::Null),
            announced: AtomicBool::new(true),
        });
        let mut contexts = vec![ContextExport::new(ContextEntry {
            context: 0,
            held: Arc::downgrade(&held),
            profile: Profile::Orbit,
            log: LogRecord::default(),
        })];
        // Its initial export failed: it goes out again before its next data.
        contexts[0].attempt = ContextAttempt::OnData;
        let queued = RecordEntry {
            event: Event::OrbitDutyCompleted,
            context: 0,
            _held: Arc::clone(&held),
            log: LogRecord::default(),
        };
        // The schedule change drops the recorder's own reference.
        drop(held);
        let health = Health::default();
        let dropped = |health: &Health| {
            health.families[Event::OrbitContext.index()]
                .dropped
                .load(Ordering::Relaxed)
        };

        forget_reclaimed(&mut contexts, &health);
        assert_eq!(contexts.len(), 1);
        assert!(matches!(contexts[0].attempt, ContextAttempt::OnData));
        assert_eq!(dropped(&health), 0);

        drop(queued);
        forget_reclaimed(&mut contexts, &health);
        assert!(contexts.is_empty());
        assert_eq!(dropped(&health), 1);
    }
}
