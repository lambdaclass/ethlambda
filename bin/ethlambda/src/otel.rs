//! Export of the node's `tracing` spans to an OpenTelemetry collector.
//!
//! Configured by the standard `OTEL_*` variables alone, which is how
//! `ethereum-package` configures every client: naming an endpoint is what
//! turns it on. See `docs/tracing.md` for the variables and the spans.

use eyre::WrapErr;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::{
    SpanExporter, WithExportConfig as _, WithTonicConfig as _,
    tonic_types::transport::ClientTlsConfig,
};
use opentelemetry_sdk::trace::SdkTracerProvider;
use tokio::runtime::Runtime;
use tracing::{Metadata, Subscriber, level_filters::LevelFilter, warn};
use tracing_subscriber::{Layer, filter::Targets, registry::LookupSpan};

/// The prefix every crate of this workspace logs its events and opens its
/// spans under.
const OWN_TARGETS: &str = "ethlambda";

/// A running trace exporter. Dropping it sends the spans still waiting for
/// their batch, so it has to outlive the work it traces.
pub(crate) struct TraceExport {
    provider: SdkTracerProvider,
    /// Runs the gRPC connection, and nothing else. The subscriber is installed
    /// before any sub-command has started a runtime, and the last batch leaves
    /// after that runtime has stopped, so the exporter cannot borrow one.
    ///
    /// `Some` until the drop, which has to take it by value.
    runtime: Option<Runtime>,
}

impl TraceExport {
    /// The exporter the environment asks for, or `None` when it names no
    /// endpoint.
    ///
    /// The SDK reads the rest itself: headers, timeout, compression, service
    /// name, resource attributes, sampler and batching.
    pub(crate) fn from_env() -> eyre::Result<Option<Self>> {
        let Some(endpoint) = otlp_variable("ENDPOINT") else {
            return Ok(None);
        };
        // Checked here because the SDK does not: building a gRPC exporter
        // makes it ignore the variable, and an HTTP collector would only show
        // as a failed export every few seconds.
        let protocol = otlp_variable("PROTOCOL");
        eyre::ensure!(
            protocol
                .as_deref()
                .is_none_or(|protocol| protocol == "grpc"),
            "OTLP protocol {:?} is not supported, only \"grpc\"",
            protocol.unwrap_or_default()
        );
        Self::to(endpoint).map(Some)
    }

    fn to(endpoint: String) -> eyre::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("otel-export")
            .enable_all()
            .build()
            .wrap_err("failed to start the trace exporter's runtime")?;
        let exporter = {
            // The connection is lazy, but its task is spawned right here.
            let _guard = runtime.enter();
            SpanExporter::builder()
                .with_tonic()
                .with_endpoint(endpoint)
                // Left alone, an `https` endpoint gets no trusted roots.
                .with_tls_config(ClientTlsConfig::new().with_enabled_roots())
                .build()?
        };
        Ok(Self {
            provider: SdkTracerProvider::builder()
                .with_batch_exporter(exporter)
                .build(),
            runtime: Some(runtime),
        })
    }

    pub(crate) fn layer<S>(&self) -> impl Layer<S> + use<S>
    where
        S: Subscriber + for<'a> LookupSpan<'a>,
    {
        trace_layer(&self.provider)
    }
}

impl Drop for TraceExport {
    fn drop(&mut self) {
        // Bounded by the SDK (5s), so a collector that does not answer cannot
        // hold the exit up for long.
        let _ = self
            .provider
            .shutdown()
            .inspect_err(|err| warn!(%err, "Failed to export the last traces"));
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

/// The value of `OTEL_EXPORTER_OTLP_TRACES_{name}`, or else of
/// `OTEL_EXPORTER_OTLP_{name}`. The specification has an empty variable count
/// as an unset one.
fn otlp_variable(name: &str) -> Option<String> {
    ["OTEL_EXPORTER_OTLP_TRACES", "OTEL_EXPORTER_OTLP"]
        .iter()
        .filter_map(|prefix| std::env::var(format!("{prefix}_{name}")).ok())
        .find(|value| !value.is_empty())
}

/// The layer that turns this workspace's spans, and the events inside them,
/// into traces.
///
/// It has a filter of its own rather than `RUST_LOG`'s, so that raising the log
/// level does not multiply what is exported. The filter is also what keeps the
/// exporter's own HTTP/2 stack from being traced.
fn trace_layer<S>(provider: &SdkTracerProvider) -> impl Layer<S> + use<S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    tracing_opentelemetry::layer()
        .with_tracer(provider.tracer(OWN_TARGETS))
        .with_filter(Targets::new().with_target(OWN_TARGETS, LevelFilter::INFO))
}

/// Whether `metadata` is one of this workspace's own spans.
///
/// They exist for the traces. The log layer leaves them out, because it would
/// otherwise prefix every line logged inside one with the span's fields, which
/// the line already carries.
pub(crate) fn is_own_span(metadata: &Metadata<'_>) -> bool {
    metadata.is_span() && metadata.target().starts_with(OWN_TARGETS)
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use opentelemetry_sdk::trace::InMemorySpanExporter;
    use tracing_subscriber::{Registry, layer::SubscriberExt as _};

    use super::*;

    /// Only this workspace's targets are exported, at INFO and above, and
    /// events become part of the span they were logged in.
    #[test]
    fn exports_own_info_spans_and_nothing_else() {
        let exporter = InMemorySpanExporter::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(exporter.clone())
            .build();
        let subscriber = Registry::default().with(trace_layer(&provider));
        tracing::subscriber::with_default(subscriber, || {
            tracing::info_span!(target: "ethlambda_blockchain", "import_block").in_scope(|| {
                tracing::info!(target: "ethlambda_blockchain", "info-event");
                tracing::debug!(target: "ethlambda_blockchain", "debug-event");
                tracing::debug_span!(target: "ethlambda_blockchain", "detail").in_scope(|| ());
                tracing::info_span!(target: "h2", "poll").in_scope(|| ());
            });
        });

        let spans = exporter.get_finished_spans().expect("exporter is up");
        let names: Vec<_> = spans.iter().map(|span| span.name.as_ref()).collect();
        assert_eq!(names, ["import_block"]);
        let events: Vec<_> = spans[0]
            .events
            .iter()
            .map(|event| event.name.as_ref())
            .collect();
        assert_eq!(events, ["info-event"]);
    }

    /// A span that is still waiting for its batch reaches the endpoint when
    /// the exporter is dropped, with no runtime around it.
    ///
    /// The peer is a bare socket rather than a gRPC server: an HTTP/2 DATA
    /// frame carries the protobuf as it is, so the span's name is on the wire.
    #[test]
    fn dropping_the_exporter_sends_the_last_spans() {
        const NAME: &[u8] = b"last-span-before-exit";
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("address"));
        let collector = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().expect("accept");
            let mut received = Vec::new();
            let mut chunk = [0; 4096];
            while !received.windows(NAME.len()).any(|window| window == NAME) {
                match peer.read(&mut chunk).expect("read") {
                    0 => return false,
                    read => received.extend_from_slice(&chunk[..read]),
                }
            }
            true
        });

        let export = TraceExport::to(endpoint).expect("a valid endpoint");
        let subscriber = Registry::default().with(export.layer());
        tracing::subscriber::with_default(subscriber, || {
            tracing::info_span!("last-span-before-exit").in_scope(|| ());
        });
        drop(export);

        assert!(collector.join().expect("collector"), "the span never came");
    }

    #[test]
    fn a_bad_endpoint_is_an_error() {
        assert!(TraceExport::to("not a uri".to_string()).is_err());
    }
}
