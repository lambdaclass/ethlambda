//! Load-path connections: HTTP/1.1, and HTTP/2 over cleartext with prior knowledge
//! (`h2c`).
//!
//! Each worker of the open-loop runner owns one [`Caller`], which carries at most one
//! request at a time. An HTTP/1.1 caller owns its connection. HTTP/2 callers share a few
//! multiplexed connections ([`SharedH2`]), so `connections x streams` requests can be in
//! flight at once, and the shape stays that way for the whole run: a timed-out stream is
//! dropped on its own (hyper resets it), and only a connection that actually closed is
//! reopened, once, for every caller on it.
//!
//! Every socket sets `TCP_NODELAY`, so small requests are not held back by Nagle's
//! algorithm on the client side.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Uri, Version, header};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpStream;
use tokio::time::Instant;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, clap::ValueEnum, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    /// HTTP/1.1, one request in flight per connection.
    Http1,
    /// HTTP/2 over cleartext with prior knowledge (`h2c`), multiplexed.
    Http2,
}

impl TransportKind {
    /// The protocol version every response on this transport must carry.
    pub fn version(self) -> Version {
        match self {
            TransportKind::Http1 => Version::HTTP_11,
            TransportKind::Http2 => Version::HTTP_2,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            TransportKind::Http1 => "http1",
            TransportKind::Http2 => "http2",
        }
    }
}

/// Renders a protocol version for reports and error samples.
pub fn version_name(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2",
        Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/?",
    }
}

/// One request as the load path sends it: built once, cloned cheaply per send.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: Method,
    /// Origin-form path and query, starting with `/`.
    pub path: String,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Bytes,
}

impl HttpRequest {
    pub fn get(path: impl Into<String>) -> Self {
        Self {
            method: Method::GET,
            path: path.into(),
            headers: Vec::new(),
            body: Bytes::new(),
        }
    }

    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.push((name, value));
        self
    }
}

/// Where load goes and over which protocol.
#[derive(Debug)]
pub struct Endpoint {
    pub kind: TransportKind,
    /// `host:port`.
    authority: String,
    /// `http://host:port`, without a trailing slash.
    base: String,
}

impl Endpoint {
    pub fn new(kind: TransportKind, url: &str) -> Result<Self> {
        let uri: Uri = url
            .parse()
            .with_context(|| format!("invalid URL {url:?}"))?;
        if uri.scheme_str() != Some("http") {
            bail!("--url must be http://host:port, got {url}");
        }
        let authority = uri
            .authority()
            .map(|a| a.as_str().to_string())
            .ok_or_else(|| anyhow!("--url has no host: {url}"))?;
        if uri.path() != "/" && !uri.path().is_empty() {
            bail!("--url must not carry a path (the Beacon API is served from /), got {url}");
        }
        Ok(Self {
            kind,
            base: format!("http://{authority}"),
            authority,
        })
    }

    pub fn describe(&self) -> &str {
        &self.base
    }

    pub fn authority(&self) -> &str {
        &self.authority
    }

    async fn tcp(&self) -> Result<TcpStream> {
        let stream = TcpStream::connect(&self.authority)
            .await
            .with_context(|| format!("connecting to {}", self.authority))?;
        stream.set_nodelay(true)?;
        Ok(stream)
    }

    pub async fn connect_http1(&self) -> Result<http1::SendRequest<Full<Bytes>>> {
        let io = TokioIo::new(self.tcp().await?);
        let (sender, connection) = http1::handshake(io).await?;
        tokio::spawn(async move {
            // The connection ends when the caller drops its sender or the peer closes.
            let _ = connection.await;
        });
        Ok(sender)
    }

    pub async fn connect_http2(&self) -> Result<http2::SendRequest<Full<Bytes>>> {
        let io = TokioIo::new(self.tcp().await?);
        let (sender, connection) = http2::Builder::new(TokioExecutor::new())
            .adaptive_window(true)
            .handshake(io)
            .await?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(sender)
    }

    /// HTTP/1.1 takes the origin form plus `Host`; HTTP/2 takes the absolute URI, from
    /// which hyper derives `:scheme`, `:authority` and `:path`.
    fn build(&self, request: &HttpRequest) -> Result<Request<Full<Bytes>>> {
        let mut builder = Request::builder().method(request.method.clone());
        builder = match self.kind {
            TransportKind::Http1 => builder
                .uri(request.path.as_str())
                .header(header::HOST, self.authority.as_str()),
            TransportKind::Http2 => builder.uri(format!("{}{}", self.base, request.path)),
        };
        let mut has_encoding = false;
        for (name, value) in &request.headers {
            has_encoding |= name == header::ACCEPT_ENCODING;
            builder = builder.header(name, value);
        }
        // Comparisons run uncompressed unless a request asks otherwise.
        if !has_encoding {
            builder = builder.header(header::ACCEPT_ENCODING, "identity");
        }
        if !request.body.is_empty() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        Ok(builder.body(Full::new(request.body.clone()))?)
    }
}

/// One response as seen by the load generator.
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub version: Version,
    pub headers: HeaderMap,
    /// From the start of the call to the response head.
    pub ttfb: Duration,
    pub body: Bytes,
}

/// One HTTP/2 connection shared by several callers. Reopened in place when it closes,
/// so the number of connections stays what the run asked for.
#[derive(Clone)]
pub struct SharedH2 {
    endpoint: Arc<Endpoint>,
    sender: Arc<tokio::sync::Mutex<http2::SendRequest<Full<Bytes>>>>,
}

impl SharedH2 {
    pub async fn connect(endpoint: Arc<Endpoint>) -> Result<Self> {
        let sender = endpoint.connect_http2().await?;
        Ok(Self {
            endpoint,
            sender: Arc::new(tokio::sync::Mutex::new(sender)),
        })
    }

    pub async fn sender(&self) -> http2::SendRequest<Full<Bytes>> {
        self.sender.lock().await.clone()
    }

    /// Reopens the connection if it is closed. Callers that saw the same failure find
    /// it reopened and do not open another.
    async fn repair(&self) -> Result<()> {
        let mut sender = self.sender.lock().await;
        if sender.is_closed() {
            *sender = self.endpoint.connect_http2().await?;
        }
        Ok(())
    }
}

enum Connection {
    Http1(http1::SendRequest<Full<Bytes>>),
    Http2(SharedH2),
}

/// A worker's handle on the server: sends one request at a time.
pub struct Caller {
    endpoint: Arc<Endpoint>,
    connection: Option<Connection>,
}

impl Caller {
    /// A caller with its own HTTP/1.1 connection, opened by [`Caller::connect`].
    pub fn new(endpoint: Arc<Endpoint>) -> Self {
        Self {
            endpoint,
            connection: None,
        }
    }

    /// A caller multiplexed on a shared HTTP/2 connection.
    pub fn shared_http2(endpoint: Arc<Endpoint>, shared: SharedH2) -> Self {
        Self {
            endpoint,
            connection: Some(Connection::Http2(shared)),
        }
    }

    /// Opens the connection now, so set-up time is not charged to the first request.
    pub async fn connect(&mut self) -> Result<()> {
        if self.connection.is_none() {
            self.connection = Some(match self.endpoint.kind {
                TransportKind::Http1 => Connection::Http1(self.endpoint.connect_http1().await?),
                TransportKind::Http2 => {
                    Connection::Http2(SharedH2::connect(self.endpoint.clone()).await?)
                }
            });
        }
        Ok(())
    }

    /// Called after a timeout. An HTTP/1.1 connection may still carry the late response,
    /// so it is dropped; an HTTP/2 stream was already reset when its future was dropped,
    /// and the connection stays.
    pub fn on_timeout(&mut self) {
        if matches!(self.connection, Some(Connection::Http1(_))) {
            self.connection = None;
        }
    }

    pub async fn call(&mut self, request: &HttpRequest) -> Result<Reply> {
        self.connect().await?;
        let start = Instant::now();
        let http_request = self.endpoint.build(request)?;
        let result = match self.connection.as_mut() {
            Some(Connection::Http1(sender)) => {
                let exchange = async {
                    sender.ready().await?;
                    let response = sender.send_request(http_request).await?;
                    Ok::<_, anyhow::Error>(response)
                };
                exchange.await
            }
            Some(Connection::Http2(shared)) => {
                let mut sender = shared.sender().await;
                let exchange = async {
                    sender.ready().await?;
                    let response = sender.send_request(http_request).await?;
                    Ok::<_, anyhow::Error>(response)
                };
                exchange.await
            }
            None => Err(anyhow!("not connected")),
        };
        let reply = match result {
            Ok(response) => {
                let ttfb = start.elapsed();
                let status = response.status().as_u16();
                let version = response.version();
                let (parts, body) = response.into_parts();
                match body.collect().await {
                    Ok(collected) => Ok(Reply {
                        status,
                        version,
                        headers: parts.headers,
                        ttfb,
                        body: collected.to_bytes(),
                    }),
                    Err(e) => Err(anyhow::Error::from(e).context("reading the response body")),
                }
            }
            Err(e) => Err(e),
        };
        if reply.is_err() {
            self.after_error().await;
        }
        reply
    }

    async fn after_error(&mut self) {
        match &self.connection {
            Some(Connection::Http1(_)) => self.connection = None,
            Some(Connection::Http2(shared)) => {
                // A failed reopen surfaces as the next call's error.
                let _ = shared.repair().await;
            }
            None => {}
        }
    }
}

/// True when `content_type`'s media type is `expected`, ignoring parameters and case.
pub fn media_type_is(content_type: Option<&HeaderValue>, expected: &str) -> bool {
    content_type
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case(expected))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_validation() {
        assert!(Endpoint::new(TransportKind::Http1, "http://127.0.0.1:5052").is_ok());
        assert!(Endpoint::new(TransportKind::Http2, "http://127.0.0.1:5052/").is_ok());
        assert!(Endpoint::new(TransportKind::Http2, "https://127.0.0.1:5052").is_err());
        assert!(Endpoint::new(TransportKind::Http1, "http://127.0.0.1:5052/eth").is_err());
        assert!(Endpoint::new(TransportKind::Http1, "not a url").is_err());
    }

    #[test]
    fn http1_uses_origin_form_and_http2_an_absolute_uri() {
        let request = HttpRequest::get("/eth/v1/node/syncing?x=1")
            .with_header(header::ACCEPT, HeaderValue::from_static("application/json"));
        let h1 = Endpoint::new(TransportKind::Http1, "http://127.0.0.1:5052").unwrap();
        let built = h1.build(&request).unwrap();
        assert_eq!(built.uri().to_string(), "/eth/v1/node/syncing?x=1");
        assert_eq!(built.headers()[header::HOST], "127.0.0.1:5052");
        assert_eq!(built.headers()[header::ACCEPT_ENCODING], "identity");
        assert!(built.headers().get(header::CONTENT_TYPE).is_none());
        let h2 = Endpoint::new(TransportKind::Http2, "http://127.0.0.1:5052").unwrap();
        let built = h2.build(&request).unwrap();
        assert_eq!(
            built.uri().to_string(),
            "http://127.0.0.1:5052/eth/v1/node/syncing?x=1"
        );
        assert!(built.headers().get(header::HOST).is_none());
    }

    #[test]
    fn media_types_ignore_parameters_and_case() {
        let json = HeaderValue::from_static("Application/JSON; charset=utf-8");
        assert!(media_type_is(Some(&json), "application/json"));
        assert!(!media_type_is(Some(&json), "application/octet-stream"));
        assert!(!media_type_is(None, "application/json"));
        let ssz = HeaderValue::from_static("application/octet-stream");
        assert!(media_type_is(Some(&ssz), "application/octet-stream"));
    }
}
