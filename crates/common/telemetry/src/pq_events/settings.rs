//! Validated standard OTLP Logs settings (`eth.telemetry/0.6`).
//!
//! Parsing is independent of process-global state so unit tests can exercise
//! precedence, percent-decoding, header validation, and TLS rules directly.

use std::{collections::BTreeMap, time::Duration};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use url::Url;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Grpc,
    HttpProtobuf,
}

/// The resource attribute an operator sets to say that everything this node's
/// Beacon API is handed comes from one producer, and which: Lighthouse's name
/// for it. Without it such an object's origin is `unknown`.
pub(crate) const PRODUCER_ATTRIBUTE: &str = "eth.cl.producer.ref";

/// The resource attribute naming the deployment record a context points at.
pub(crate) const DEPLOYMENT_ATTRIBUTE: &str = "eth.deployment.ref";

#[derive(Clone)]
pub struct ExportSettings {
    pub endpoint: String,
    pub protocol: Protocol,
    pub node_id: String,
    pub service_name: String,
    pub resources: BTreeMap<String, String>,
    pub headers: BTreeMap<String, String>,
    pub gzip: bool,
    pub timeout: Duration,
    pub certificate: Option<Vec<u8>>,
    pub client_certificate: Option<Vec<u8>>,
    pub client_key: Option<Vec<u8>>,
    pub ignored_instance_id: bool,
}

impl std::fmt::Debug for ExportSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportSettings")
            .field("endpoint", &self.endpoint_authority())
            .field("protocol", &self.protocol)
            .field("node_id", &self.node_id)
            .field("service_name", &self.service_name)
            .field("gzip", &self.gzip)
            .field("timeout", &self.timeout)
            .field("headers", &"<redacted>")
            .field(
                "client_key",
                &self.client_key.as_ref().map(|_| "<redacted>"),
            )
            .finish_non_exhaustive()
    }
}

impl ExportSettings {
    /// Settings for `endpoint` over `protocol`, with no headers, compression
    /// or TLS material and a 2 s export timeout: what a test or an embedding
    /// process sets explicitly instead of reading `OTEL_*`.
    pub fn new(
        endpoint: impl Into<String>,
        protocol: Protocol,
        node_id: impl Into<String>,
        service_name: impl Into<String>,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            protocol,
            node_id: node_id.into(),
            service_name: service_name.into(),
            resources: BTreeMap::new(),
            headers: BTreeMap::new(),
            gzip: false,
            timeout: Duration::from_secs(2),
            certificate: None,
            client_certificate: None,
            client_key: None,
            ignored_instance_id: false,
        }
    }

    /// The endpoint's scheme, host and port, which is what a log may show: a
    /// deployment can carry a secret in its userinfo, path or query.
    pub fn endpoint_authority(&self) -> String {
        let Ok(url) = Url::parse(&self.endpoint) else {
            return "<unreadable>".into();
        };
        let host = url.host_str().unwrap_or_default();
        match url.port() {
            Some(port) => format!("{}://{host}:{port}", url.scheme()),
            None => format!("{}://{host}", url.scheme()),
        }
    }

    /// Check the TLS material before either transport's client is built from
    /// it: each file that is set holds at least one certificate (a key, for
    /// the key's), the client's certificate and key come together, and only an
    /// `https` endpoint takes any. Both transports then refuse the same files.
    pub(crate) fn validate_tls(&self) -> Result<(), String> {
        if self.client_certificate.is_some() != self.client_key.is_some() {
            return Err("OTLP client certificate and key must be supplied together".into());
        }
        if (self.certificate.is_some() || self.client_key.is_some())
            && !self.endpoint.starts_with("https://")
        {
            return Err("OTLP trust/mTLS settings require an https endpoint".into());
        }
        if let Some(pem) = &self.certificate {
            for certificate in certificates(pem, "CA certificate")? {
                rustls::RootCertStore::empty()
                    .add(certificate)
                    .map_err(|_| "invalid OTLP CA certificate")?;
            }
        }
        if let Some(pem) = &self.client_certificate {
            certificates(pem, "client certificate")?;
        }
        if let Some(pem) = &self.client_key {
            PrivateKeyDer::from_pem_slice(pem)
                .map_err(|_| "invalid OTLP client private key PEM")?;
        }
        Ok(())
    }

    pub fn from_env(default_service_name: &str) -> Result<Self, String> {
        let mut values = BTreeMap::new();
        for name in ["OTEL_RESOURCE_ATTRIBUTES", "OTEL_SERVICE_NAME"]
            .into_iter()
            .map(str::to_owned)
            .chain(
                [
                    "ENDPOINT",
                    "PROTOCOL",
                    "HEADERS",
                    "COMPRESSION",
                    "TIMEOUT",
                    "CERTIFICATE",
                    "CLIENT_CERTIFICATE",
                    "CLIENT_KEY",
                ]
                .into_iter()
                .flat_map(|suffix| {
                    [
                        format!("OTEL_EXPORTER_OTLP_{suffix}"),
                        format!("OTEL_EXPORTER_OTLP_LOGS_{suffix}"),
                    ]
                }),
            )
        {
            match std::env::var(&name) {
                Ok(value) => {
                    values.insert(name, value);
                }
                Err(std::env::VarError::NotPresent) => {}
                Err(std::env::VarError::NotUnicode(_)) => {
                    return Err(format!("{name} must be UTF-8"));
                }
            }
        }
        Self::parse(default_service_name, |name| values.get(name).cloned())
    }

    pub(crate) fn parse(
        default_service_name: &str,
        raw_get: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, String> {
        // OTel treats the empty string as unset. Whitespace is not an empty value.
        let get = |name: &str| raw_get(name).filter(|value| !value.is_empty());
        let setting = |suffix: &str| {
            get(&format!("OTEL_EXPORTER_OTLP_LOGS_{suffix}"))
                .or_else(|| get(&format!("OTEL_EXPORTER_OTLP_{suffix}")))
        };

        let protocol = match setting("PROTOCOL").as_deref().unwrap_or("grpc") {
            "grpc" => Protocol::Grpc,
            "http/protobuf" => Protocol::HttpProtobuf,
            _ => return Err("OTLP Logs protocol must be grpc or http/protobuf".into()),
        };

        let endpoint = if let Some(endpoint) = get("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT") {
            endpoint
        } else if let Some(base) = get("OTEL_EXPORTER_OTLP_ENDPOINT") {
            validate_url(&base, protocol)?;
            if protocol == Protocol::HttpProtobuf {
                let mut url = Url::parse(&base).map_err(|_| "invalid OTLP endpoint")?;
                url.set_path(&format!("{}/v1/logs", url.path().trim_end_matches('/')));
                url.to_string()
            } else {
                base
            }
        } else {
            match protocol {
                Protocol::Grpc => "http://localhost:4317",
                Protocol::HttpProtobuf => "http://localhost:4318/v1/logs",
            }
            .into()
        };
        validate_url(&endpoint, protocol)?;

        let mut resources = parse_pairs(
            get("OTEL_RESOURCE_ATTRIBUTES").as_deref().unwrap_or(""),
            "OTEL_RESOURCE_ATTRIBUTES",
        )?;
        let node_id = resources
            .get("eth.node.id")
            .cloned()
            .ok_or("OTEL_RESOURCE_ATTRIBUTES must provide eth.node.id")?;
        if node_id.trim().is_empty() || node_id.len() > 256 {
            return Err("eth.node.id must contain 1 to 256 bytes".into());
        }
        let service_name = get("OTEL_SERVICE_NAME")
            .or_else(|| resources.get("service.name").cloned())
            .unwrap_or_else(|| default_service_name.into());
        if service_name.trim().is_empty() || service_name.len() > 256 {
            return Err("service.name must contain 1 to 256 bytes".into());
        }
        for name in [PRODUCER_ATTRIBUTE, DEPLOYMENT_ATTRIBUTE] {
            if let Some(value) = resources.get(name)
                && (value.trim().is_empty() || value.len() > 256)
            {
                return Err(format!("{name} must contain 1 to 256 bytes"));
            }
        }
        let ignored_instance_id = resources.remove("service.instance.id").is_some();
        resources.insert("service.name".into(), service_name.clone());

        // Header names are case-insensitive, and gRPC sends them lowercased
        // (HTTP/2): a name given as `Authorization` is the same header.
        let mut headers = BTreeMap::new();
        for (key, value) in
            parse_pairs(setting("HEADERS").as_deref().unwrap_or(""), "OTLP headers")?
        {
            if headers.insert(key.to_ascii_lowercase(), value).is_some() {
                return Err("duplicate key in OTLP headers".into());
            }
        }
        for (key, value) in &headers {
            http::header::HeaderName::from_bytes(key.as_bytes())
                .map_err(|_| "invalid OTLP header name")?;
            let hv = http::header::HeaderValue::from_str(value)
                .map_err(|_| "invalid OTLP header value")?;
            if protocol == Protocol::Grpc {
                if key.ends_with("-bin") {
                    return Err("OTLP gRPC binary headers are unsupported".into());
                }
                if hv.as_bytes().iter().any(|&b| !(0x20..=0x7e).contains(&b)) {
                    return Err("invalid OTLP gRPC metadata value".into());
                }
            }
        }

        let gzip = match setting("COMPRESSION").as_deref() {
            None | Some("none") => false,
            Some("gzip") => true,
            _ => return Err("OTLP Logs compression must be unset, none or gzip".into()),
        };

        let timeout = match setting("TIMEOUT") {
            None => Duration::from_secs(10),
            Some(value) => Duration::from_millis(
                value
                    .parse::<u64>()
                    .map_err(|_| "OTLP timeout must be positive integer milliseconds")?,
            ),
        };
        if timeout.is_zero() {
            return Err("OTLP timeout must be positive".into());
        }

        let read = |name: &str| -> Result<Option<Vec<u8>>, String> {
            setting(name)
                .map(|path| {
                    std::fs::read(path).map_err(|_| format!("cannot read OTLP {name} file"))
                })
                .transpose()
        };
        let certificate = read("CERTIFICATE")?;
        let client_certificate = read("CLIENT_CERTIFICATE")?;
        let client_key = read("CLIENT_KEY")?;

        let settings = Self {
            endpoint,
            protocol,
            node_id,
            service_name,
            resources,
            headers,
            gzip,
            timeout,
            certificate,
            client_certificate,
            client_key,
            ignored_instance_id,
        };
        settings.validate_tls()?;
        Ok(settings)
    }
}

/// Every certificate of a PEM file, named `what` in the error: at least one,
/// since a file with none would leave the client trusting, or presenting,
/// something other than what the operator asked for.
pub(crate) fn certificates(pem: &[u8], what: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let certificates = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| format!("invalid OTLP {what} PEM"))?;
    if certificates.is_empty() {
        return Err(format!("the OTLP {what} file holds no certificate"));
    }
    Ok(certificates)
}

pub(crate) fn validate_url(endpoint: &str, protocol: Protocol) -> Result<Url, String> {
    let url = Url::parse(endpoint).map_err(|_| "invalid OTLP Logs endpoint URL")?;
    if endpoint.trim() != endpoint
        || !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port() == Some(0)
    {
        return Err(
            "OTLP Logs endpoint requires http/https host, no credentials or fragment, and a nonzero port"
                .into(),
        );
    }
    if protocol == Protocol::Grpc && (!matches!(url.path(), "" | "/") || url.query().is_some()) {
        return Err("OTLP gRPC endpoint paths and queries are unsupported".into());
    }
    Ok(url)
}

fn decode_percent(value: &str) -> Result<String, String> {
    let mut bytes = Vec::with_capacity(value.len());
    let mut iter = value.bytes();
    while let Some(byte) = iter.next() {
        if byte == b'%' {
            let digit = |b: u8| (b as char).to_digit(16).map(|v| v as u8);
            let high = iter
                .next()
                .and_then(digit)
                .ok_or("invalid percent encoding in OTel settings")?;
            let low = iter
                .next()
                .and_then(digit)
                .ok_or("invalid percent encoding in OTel settings")?;
            bytes.push(high * 16 + low);
        } else {
            bytes.push(byte);
        }
    }
    String::from_utf8(bytes).map_err(|_| "OTel settings must be UTF-8".into())
}

fn parse_pairs(value: &str, name: &str) -> Result<BTreeMap<String, String>, String> {
    let mut result = BTreeMap::new();
    if value.is_empty() {
        return Ok(result);
    }
    for pair in value.split(',') {
        let (key, val) = pair
            .split_once('=')
            .ok_or_else(|| format!("malformed {name} key/value list"))?;
        let key = decode_percent(key.trim())?;
        let val = decode_percent(val.trim())?;
        if key.is_empty() {
            return Err(format!("empty key in {name}"));
        }
        if result.insert(key, val).is_some() {
            return Err(format!("duplicate key in {name}"));
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(entries: &[(&str, &str)]) -> Result<ExportSettings, String> {
        let mut values: BTreeMap<String, String> = [(
            "OTEL_RESOURCE_ATTRIBUTES".into(),
            "eth.node.id=ethlambda-1".into(),
        )]
        .into();
        values.extend(entries.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        ExportSettings::parse("ethlambda-bn", |key| values.get(key).cloned())
    }

    #[test]
    fn standard_protocol_endpoint_precedence_and_signal_path() {
        let defaults = parse(&[]).unwrap();
        assert_eq!(defaults.protocol, Protocol::Grpc);
        assert_eq!(defaults.endpoint, "http://localhost:4317");

        let specific = parse(&[
            ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"),
            ("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", "http/protobuf"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "https://collector/base/"),
            (
                "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
                "https://collector/custom/logs",
            ),
        ])
        .unwrap();
        assert_eq!(specific.protocol, Protocol::HttpProtobuf);
        assert_eq!(specific.endpoint, "https://collector/custom/logs");

        let general = parse(&[
            ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "https://collector/base/"),
        ])
        .unwrap();
        assert_eq!(general.endpoint, "https://collector/base/v1/logs");
        assert_eq!(
            parse(&[("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")])
                .unwrap()
                .endpoint,
            "http://localhost:4318/v1/logs"
        );
        assert_eq!(
            parse(&[("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "")])
                .unwrap()
                .endpoint,
            "http://localhost:4317"
        );
        assert!(parse(&[("OTEL_EXPORTER_OTLP_PROTOCOL", "http/json")]).is_err());
    }

    #[test]
    fn headers_identity_compression_and_timeout_are_validated() {
        let parsed = parse(&[
            ("OTEL_EXPORTER_OTLP_HEADERS", "authorization=discarded"),
            (
                "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
                "authorization=Bearer%20example%2Cvalue,x-test=a+b%3Dc",
            ),
            ("OTEL_EXPORTER_OTLP_LOGS_COMPRESSION", "gzip"),
            ("OTEL_EXPORTER_OTLP_LOGS_TIMEOUT", "1250"),
            (
                "OTEL_RESOURCE_ATTRIBUTES",
                "eth.node.id=node-a,service.instance.id=ignored,deployment.environment.name=devnet",
            ),
            ("OTEL_SERVICE_NAME", "custom-bn"),
        ])
        .unwrap();
        assert_eq!(parsed.headers["authorization"], "Bearer example,value");
        assert_eq!(parsed.headers["x-test"], "a+b=c");
        assert!(parsed.gzip);
        assert_eq!(parsed.timeout, Duration::from_millis(1250));
        assert_eq!(parsed.service_name, "custom-bn");
        assert!(parsed.ignored_instance_id);
        assert!(!parsed.resources.contains_key("service.instance.id"));
        assert!(!format!("{parsed:?}").contains("Bearer"));

        for (name, value) in [
            ("OTEL_RESOURCE_ATTRIBUTES", ""),
            ("OTEL_RESOURCE_ATTRIBUTES", "eth.node.id="),
            ("OTEL_EXPORTER_OTLP_LOGS_TIMEOUT", "0"),
            ("OTEL_EXPORTER_OTLP_LOGS_TIMEOUT", "NaN"),
            ("OTEL_EXPORTER_OTLP_LOGS_COMPRESSION", "zstd"),
            ("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "broken"),
            ("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "authorization=%zz"),
            ("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "authorization=a%0Db"),
            ("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "x=a,x=b"),
            ("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "x=a,X=b"),
            ("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "x-bin=raw"),
        ] {
            assert!(parse(&[(name, value)]).is_err(), "{name}={value}");
        }
        // `none` is the standard spelling of no compression, and a header
        // name's case does not matter: gRPC sends it lowercased.
        let standard = parse(&[
            ("OTEL_EXPORTER_OTLP_LOGS_COMPRESSION", "none"),
            (
                "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
                "Authorization=Basic%20abc",
            ),
        ])
        .unwrap();
        assert!(!standard.gzip);
        assert_eq!(standard.headers["authorization"], "Basic abc");
        assert!(parse(&[("OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE", "/definitely/missing")]).is_err());
    }

    /// Every TLS file must hold what it is named for, over either transport,
    /// before a client is built from it.
    #[test]
    fn tls_files_hold_at_least_one_certificate_over_either_transport() {
        let generated = rcgen::generate_simple_self_signed(["collector".to_owned()]).unwrap();
        let ca_pem = generated.cert.pem();
        let dir = std::env::temp_dir().join(format!("otlp-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = |name: &str, contents: &str| {
            let path = dir.join(name);
            std::fs::write(&path, contents).unwrap();
            path.to_str().unwrap().to_owned()
        };
        let ca = file("ca.pem", &ca_pem);
        let bundle = file("bundle.pem", &format!("{ca_pem}{ca_pem}"));
        let key = file("key.pem", &generated.key_pair.serialize_pem());
        let empty = file("empty.pem", "");
        let text = file("text.pem", "not a certificate\n");
        let der = file(
            "der.pem",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        );
        for protocol in ["grpc", "http/protobuf"] {
            let with = |entries: &[(&str, &str)]| {
                let mut all = vec![
                    ("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", protocol),
                    ("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "https://collector:4317"),
                ];
                all.extend(entries);
                parse(&all)
            };
            let trust = "OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE";
            let chain = "OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE";
            let secret = "OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY";
            assert!(with(&[(trust, &ca)]).is_ok(), "{protocol}");
            assert!(with(&[(trust, &bundle)]).is_ok(), "{protocol}");
            assert!(with(&[(chain, &ca), (secret, &key)]).is_ok(), "{protocol}");
            for bad in [&empty, &text, &key, &der] {
                assert!(with(&[(trust, bad)]).is_err(), "{protocol} {bad}");
            }
            for bad in [&empty, &text, &key] {
                let client = [(chain, bad.as_str()), (secret, &key)];
                assert!(with(&client).is_err(), "{protocol} {bad}");
            }
            for bad in [&empty, &text, &ca] {
                let client = [(chain, ca.as_str()), (secret, bad)];
                assert!(with(&client).is_err(), "{protocol} {bad}");
            }
            assert!(
                with(&[(chain, &ca)]).is_err(),
                "a certificate needs its key"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A log shows where records go, not the credentials on the way.
    #[test]
    fn a_shown_endpoint_is_its_scheme_host_and_port() {
        for (endpoint, shown) in [
            (
                "https://user:hunter2@collector:4318/tenant-token/v1/logs?key=hunter2",
                "https://collector:4318",
            ),
            ("http://localhost:4317", "http://localhost:4317"),
            ("https://collector/v1/logs", "https://collector"),
            ("http://[::1]:4317/", "http://[::1]:4317"),
            ("hunter2", "<unreadable>"),
        ] {
            let settings = ExportSettings::new(endpoint, Protocol::HttpProtobuf, "node", "service");
            assert_eq!(settings.endpoint_authority(), shown);
            let debug = format!("{settings:?}");
            assert!(debug.contains(shown), "{debug}");
            for secret in ["hunter2", "tenant-token"] {
                assert!(!debug.contains(secret), "{debug}");
            }
        }
    }
}
