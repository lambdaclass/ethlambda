//! OTLP Logs v1 protobuf codec, HTTP/protobuf + gRPC HTTP/2 exporters, and
//! bounded async batch worker (`eth.telemetry/0.6`, registry `0.12.0`).
//!
//! Built directly on `prost` + `reqwest` + `hyper`/`hyper-rustls` so that:
//! 1. No `opentelemetry-sdk` or `tonic` crate graph is added to `Cargo.lock`.
//! 2. `ExportLogsPartialSuccess.rejected_log_records` is observed directly for
//!    `EXPORTER_HEALTH.md` accounting.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::sync::{
    Arc,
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
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use serde_json::Value;
use tokio::sync::{Notify, mpsc, watch};

use super::{
    Config, EVENT_NAMES, Mode, Record, SCHEMA_VERSION,
    health::{DropReason, Health},
    is_cl_index,
    settings::Protocol,
};

const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const PROTOBUF_CONTENT_TYPE: &str = "application/x-protobuf";
const GRPC_CONTENT_TYPE: &str = "application/grpc+proto";
const GRPC_EXPORT_PATH: &str = "/opentelemetry.proto.collector.logs.v1.LogsService/Export";
const SEVERITY_NUMBER_INFO: i32 = 9;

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
            Err("unsupported double/bytes AnyValue in canonical PQ event".into())
        }
    }
}

/// The payload attribute prefix of `event_name`'s family (`spec/common.md`,
/// "Wire representation"): `eth.cl.` for the CL object family, `pq.` for the
/// PQ family.
pub(crate) fn payload_prefix(event_name: &str) -> &'static str {
    if event_name.starts_with("eth.cl.") {
        "eth.cl."
    } else {
        "pq."
    }
}

pub(crate) fn error_type(record: &Record) -> Option<&str> {
    fn reason_or<'a>(obj: &'a Value, reason_key: &str, outcome: &'static str) -> &'a str {
        obj.get(reason_key)
            .and_then(Value::as_str)
            .filter(|r| !r.is_empty() && *r != "none")
            .unwrap_or(outcome)
    }
    const PROCESSING_FAILURES: &[&str] = &["rejected", "error", "dropped", "decode_error"];
    let data = &record.data;
    match record.event_name.as_str() {
        "pq.aggregate_publication" => {
            let result = data.get("result")?;
            (result.get("outcome").and_then(Value::as_str) == Some("failed"))
                .then(|| reason_or(result, "reason", "failed"))
        }
        "pq.aggregate_receive_incomplete" => {
            let outcome = match data.get("outcome").and_then(Value::as_str) {
                Some("failed") => "failed",
                Some("expired") => "expired",
                _ => return None,
            };
            Some(reason_or(data, "reason", outcome))
        }
        "pq.aggregate_processed" => {
            if data.get("pool_outcome").and_then(Value::as_str) == Some("error") {
                return Some(reason_or(data, "pool_reason", "error"));
            }
            if let Some(&outcome) = data
                .get("outcome")
                .and_then(Value::as_str)
                .and_then(|o| PROCESSING_FAILURES.iter().find(|&&f| f == o))
            {
                return Some(reason_or(data, "reason", outcome));
            }
            let admission = data.get("admission")?;
            (admission.get("outcome").and_then(Value::as_str) == Some("rejected"))
                .then(|| reason_or(admission, "reason", "rejected"))
        }
        "pq.validation_batch" => (data.get("outcome").and_then(Value::as_str) == Some("failed"))
            .then(|| reason_or(data, "reason", "failed")),
        "eth.cl.object_stage" => {
            let outcome = match data.get("outcome").and_then(Value::as_str) {
                Some("invalid") => "invalid",
                Some("error") => "error",
                _ => return None,
            };
            Some(reason_or(data, "reason", outcome))
        }
        "eth.cl.object_publication" => {
            let result = data.get("result")?;
            (result.get("outcome").and_then(Value::as_str) == Some("failed"))
                .then(|| reason_or(result, "reason", "failed"))
        }
        "eth.cl.object_processed" => {
            if let Some(&outcome) = data
                .get("outcome")
                .and_then(Value::as_str)
                .and_then(|o| PROCESSING_FAILURES.iter().find(|&&f| f == o))
            {
                return Some(reason_or(data, "reason", outcome));
            }
            let admission = data.get("admission")?;
            (admission.get("outcome").and_then(Value::as_str) == Some("rejected"))
                .then(|| reason_or(admission, "reason", "rejected"))
        }
        "pq.operation_completed" => {
            let outcome = match data.get("outcome").and_then(Value::as_str) {
                Some("failed") => "failed",
                Some("expired") => "expired",
                _ => return None,
            };
            Some(reason_or(data, "reason", outcome))
        }
        "pq.duty_completed" => {
            let outcome = match data.get("outcome").and_then(Value::as_str) {
                Some("failed") => "failed",
                Some("unavailable") => "unavailable",
                Some("missed_deadline") => "missed_deadline",
                _ => return None,
            };
            Some(reason_or(data, "reason", outcome))
        }
        _ => None,
    }
}

pub(crate) fn build_resource(config: &Config, process_id: &str) -> Resource {
    let mut attrs = config.settings.resources.clone();
    attrs.insert("eth.node.id".into(), config.node_id.clone());
    attrs.insert("service.name".into(), config.service_name.clone());
    attrs.insert("service.instance.id".into(), process_id.to_owned());
    Resource {
        attributes: attrs.into_iter().map(|(k, v)| string_kv(k, v)).collect(),
        dropped_attributes_count: 0,
    }
}

pub(crate) fn to_log_record(record: &Record, observed_unix_nano: u64) -> LogRecord {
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
    let prefix = payload_prefix(&record.event_name);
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

    LogRecord {
        time_unix_nano: record.timestamp_unix_ns.parse::<u64>().unwrap_or_default(),
        severity_number: SEVERITY_NUMBER_INFO,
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
                    name: "ethlambda.eth.telemetry".into(),
                    version: "0.12.0".into(),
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

/// Reconstruct canonical [`Record`]s from an OTLP `ExportLogsServiceRequest` per
/// `INGESTION.md` Section 2 (used by conformance and round-trip tests).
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
                if lr.event_name.is_empty() {
                    return Err("missing LogRecord event_name".into());
                }
                let mut seen_keys = std::collections::HashSet::new();
                let mut schema_version = None;
                let mut context_id = None;
                let mut mode = None;
                let mut event_seq = None;
                let mut seen_error_type = None;
                let mut data = serde_json::Map::new();
                let prefix = payload_prefix(&lr.event_name);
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
                            } else if other.starts_with("pq.") || other.starts_with("eth.cl.") {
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
                let base = config.endpoint.trim_end_matches('/');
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
                if let Some(cert) = &settings.certificate {
                    builder = builder.add_root_certificate(
                        reqwest::Certificate::from_pem(cert)
                            .map_err(|_| "invalid OTLP CA certificate")?,
                    );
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
                    endpoint: config.endpoint.clone(),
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

fn build_rustls_config(settings: &super::ExportSettings) -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(cert_pem) = &settings.certificate {
        let certs = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "invalid OTLP CA certificate PEM")?;
        if certs.is_empty() {
            return Err("empty OTLP CA certificate PEM".into());
        }
        for cert in certs {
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
        let certs = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "invalid OTLP client certificate PEM")?;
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

fn decode_grpc_response(
    initial_headers: &HeaderMap,
    trailers: Option<&HeaderMap>,
    body: &[u8],
) -> Result<ExportLogsServiceResponse, ExportError> {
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
    if body.is_empty() {
        return Ok(ExportLogsServiceResponse::default());
    }
    if body.len() < 5 {
        return Err(ExportError::Failed);
    }
    let compressed = body[0];
    if compressed != 0 {
        // Request uses identity response encoding (`grpc-accept-encoding` not advertised as gzip).
        return Err(ExportError::Failed);
    }
    let msg_len = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
    if body.len() != 5 + msg_len || msg_len > MAX_RESPONSE_BYTES {
        return Err(ExportError::Failed);
    }
    ExportLogsServiceResponse::decode(&body[5..]).map_err(|_| ExportError::Failed)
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
                if response
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .is_some_and(|header| {
                        header
                            .to_str()
                            .ok()
                            .and_then(|value| value.split(';').next())
                            .is_none_or(|media_type| {
                                !media_type
                                    .trim()
                                    .eq_ignore_ascii_case(PROTOBUF_CONTENT_TYPE)
                            })
                    })
                {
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

pub(crate) struct QueuedEntry {
    pub(crate) family_index: usize,
    pub(crate) log: LogRecord,
}

#[derive(Default)]
enum ContextAttempt {
    #[default]
    Initial,
    OnData,
    Complete,
}

/// One family's context and what the collector has said about it.
struct ContextExport {
    /// [`EVENT_NAMES`] index of the context event.
    index: usize,
    log: LogRecord,
    attempt: ContextAttempt,
    /// The collector acknowledged the context.
    acknowledged: bool,
    /// The context is settled without an acknowledgement: a valid partial
    /// response rejected it, and its terminal drop is already counted.
    rejected: bool,
}

impl ContextExport {
    fn new(index: usize, log: LogRecord) -> Self {
        Self {
            index,
            log,
            attempt: ContextAttempt::Initial,
            acknowledged: false,
            rejected: false,
        }
    }

    /// Whether this context is the one event `index`'s records reference.
    fn covers(&self, index: usize) -> bool {
        is_cl_index(self.index) == is_cl_index(index)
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

/// Export the contexts still due and `batch`'s records, grouped by event.
/// Returns `false` when the shutdown `deadline` passed, every record not yet
/// exported then counted as a shutdown drop.
async fn flush(
    exporter: &mut Exporter,
    contexts: &mut [ContextExport],
    batch: &mut Vec<QueuedEntry>,
    health: &Health,
    deadline: &mut Deadline,
) -> bool {
    let initial = contexts
        .iter()
        .any(|context| matches!(context.attempt, ContextAttempt::Initial));
    if batch.is_empty() && !initial {
        return true;
    }

    let mut groups: [Vec<LogRecord>; EVENT_NAMES.len()] = std::array::from_fn(|_| Vec::new());
    for entry in batch.drain(..) {
        if let Some(group) = groups.get_mut(entry.family_index) {
            group.push(entry.log);
        }
    }

    // A context goes out at the first flush, and again before a later batch
    // of its own family's records once an export failed: a definite failure
    // of its own family's request, or any retryable one, which may mean a
    // new connection to a collector that never saw it. A valid partial
    // response settles it: the specification forbids retrying that request,
    // so it is not sent again for the response itself, and never holds its
    // family's records back.
    let mut transport_down = false;
    let mut out_of_time = false;
    let mut available = [true; EVENT_NAMES.len()];
    for context in contexts.iter_mut() {
        let has_data = groups
            .iter()
            .enumerate()
            .any(|(index, group)| context.covers(index) && !group.is_empty());
        let due = match context.attempt {
            ContextAttempt::Initial => true,
            ContextAttempt::OnData => has_data,
            ContextAttempt::Complete => false,
        };
        if !due {
            continue;
        }
        let family_available = if transport_down || out_of_time {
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
                        health.unconfirmed(context.index, 1);
                    }
                    context.acknowledged = true;
                    true
                }
                Ok(Outcome::Rejected(count)) => {
                    health.export_rejected(context.index, count);
                    if !context.acknowledged && !context.rejected {
                        health.dropped(context.index, DropReason::ExportRejected, 1);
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
        for (index, slot) in available.iter_mut().enumerate() {
            if context.covers(index) {
                *slot = family_available;
            }
        }
    }

    for (index, group) in groups
        .iter()
        .enumerate()
        .filter(|(_, group)| !group.is_empty())
    {
        let count = group.len() as u64;
        if out_of_time {
            health.dropped(index, DropReason::Shutdown, count);
            continue;
        }
        if transport_down || !available[index] {
            health.dropped(index, DropReason::ExportFailed, count);
            continue;
        }
        let Sent::Done(result) = send(exporter, group, health, deadline).await else {
            out_of_time = true;
            health.dropped(index, DropReason::Shutdown, count);
            continue;
        };
        match result {
            Ok(Outcome::Full) => health.unconfirmed(index, count),
            Ok(Outcome::Warning) => {
                health.export_warning();
                health.unconfirmed(index, count);
            }
            Ok(Outcome::Rejected(rejected)) => {
                health.export_rejected(index, rejected);
                health.dropped(index, DropReason::ExportRejected, rejected);
                health.unconfirmed(index, count.saturating_sub(rejected));
            }
            Err(error) => {
                health.export_error();
                health.dropped(index, DropReason::ExportFailed, count);
                transport_down = matches!(error, ExportError::Unavailable);
                // Announce this family's context again before its next
                // records: the collector may not have kept it.
                for context in contexts.iter_mut() {
                    if context.covers(index) {
                        context.attempt = ContextAttempt::OnData;
                    }
                }
            }
        }
    }
    // A retryable failure is the transport's, shared by every family: the
    // next connection may reach a collector that holds no context at all.
    if transport_down {
        for context in contexts.iter_mut() {
            if matches!(context.attempt, ContextAttempt::Complete) {
                context.attempt = ContextAttempt::OnData;
            }
        }
    }
    !out_of_time
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run(
    mut exporter: Exporter,
    config: Config,
    mut receiver: mpsc::Receiver<QueuedEntry>,
    contexts: Vec<(usize, LogRecord)>,
    health: Arc<Health>,
    stop: Arc<Notify>,
    finished: Arc<Notify>,
    done: Arc<AtomicBool>,
    mut deadline: Deadline,
) {
    let mut batch = Vec::with_capacity(config.batch_size);
    let mut contexts: Vec<ContextExport> = contexts
        .into_iter()
        .map(|(index, log)| ContextExport::new(index, log))
        .collect();
    let mut interval = tokio::time::interval(config.flush_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = stop.notified() => {
                receiver.close();
                break;
            }
            entry = receiver.recv() => match entry {
                Some(entry) => {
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
        if !in_time {
            health.dropped(entry.family_index, DropReason::Shutdown, 1);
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
            health.dropped(entry.family_index, DropReason::Shutdown, 1);
        }
    }
    for context in &contexts {
        if !context.acknowledged && !context.rejected {
            health.dropped(context.index, DropReason::Shutdown, 1);
        }
    }
    done.store(true, Ordering::Release);
    finished.notify_waiters();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(code: i32) -> Result<ExportLogsServiceResponse, ExportError> {
        let mut headers = HeaderMap::new();
        headers.insert("grpc-status", HeaderValue::from(code));
        decode_grpc_response(&headers, None, &[])
    }

    #[test]
    fn only_otlps_retryable_grpc_codes_are_retried() {
        for code in [1, 4, 10, 11, 14, 15] {
            assert_eq!(
                status(code).unwrap_err(),
                ExportError::Unavailable,
                "{code}"
            );
        }
        // RESOURCE_EXHAUSTED needs a `RetryInfo` this exporter does not read.
        for code in [2, 3, 5, 6, 7, 8, 9, 12, 13, 16] {
            assert_eq!(status(code).unwrap_err(), ExportError::Failed, "{code}");
        }
        assert!(status(0).is_ok());
    }
}
