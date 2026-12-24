//! Live, public-facing view of one ethlambda beacon node. One collector
//! follows the node and fans out to every browser, so viewers add no load to
//! it. See the README.

mod compare;
mod config;
mod node;
mod phases;
mod prom;
mod state;
mod telemetry;
mod votes;

use std::convert::Infallible;
use std::path::PathBuf;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::get;
use clap::Parser;
use futures_util::{Stream, StreamExt, stream};
use tokio_stream::wrappers::BroadcastStream;
use tower_http::services::ServeDir;

use crate::config::Config;
use crate::state::{CompareMeta, Hub, Update};

#[derive(Parser)]
#[command(name = "live-dashboard")]
struct Args {
    #[arg(long, default_value = "config.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let config = Config::load(&Args::parse().config)?;

    // Per read, not per request: the event stream never ends, and the node's
    // keep-alives (every 15 s) bound the silence of a healthy one.
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .read_timeout(Duration::from_secs(45))
        .build()?;

    let mut meta = node::fetch_meta(&client, &config.node).await?;
    meta.compare = config.compare.as_ref().map(|c| CompareMeta {
        clients: c.clients.clone(),
        setup: c.setup.clone(),
        telemetry: c.telemetry_listen.is_some(),
    });
    let hub = Hub::new(meta.clone());

    let node = config.node;
    tokio::spawn(node::follow_events(
        client.clone(),
        node.clone(),
        meta,
        hub.clone(),
    ));
    tokio::spawn(node::poll_metrics(
        client.clone(),
        node.clone(),
        hub.clone(),
    ));
    tokio::spawn(votes::follow(
        client.clone(),
        node.api_url.clone(),
        0,
        hub.clone(),
    ));
    tokio::spawn(node::poll_peers(client.clone(), node, hub.clone()));
    if let Some(compare) = config.compare {
        if let Some(api_url) = compare.api_url.clone() {
            tokio::spawn(votes::follow(client.clone(), api_url, 1, hub.clone()));
        }
        if let Some(listen) = compare.telemetry_listen {
            let hub = hub.clone();
            tokio::spawn(async move {
                if let Err(err) = telemetry::follow(listen, hub).await {
                    tracing::error!(%listen, %err, "no longer following telemetry");
                }
            });
        }
        tokio::spawn(compare::run(client, compare, hub.clone()));
    }

    let app = Router::new()
        .route("/stream", get(stream_handler))
        .with_state(hub)
        .fallback_service(ServeDir::new(config.static_dir));
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    tracing::info!(listen = %config.listen, "live dashboard ready");
    axum::serve(listener, app).await?;
    Ok(())
}

/// A snapshot, then every update. A browser too slow to keep up is
/// disconnected; it reconnects by itself and starts from a new snapshot.
async fn stream_handler(
    State(hub): State<Hub>,
) -> (
    [(&'static str, &'static str); 1],
    Sse<impl Stream<Item = Result<Event, Infallible>>>,
) {
    let (snapshot, updates) = hub.subscribe();
    let updates = BroadcastStream::new(updates)
        .take_while(|update| std::future::ready(update.is_ok()))
        .filter_map(|update| std::future::ready(update.ok()));
    let events = stream::once(std::future::ready(snapshot))
        .chain(updates)
        .map(|Update { event, data }| Ok(Event::default().event(event).data(&*data)));
    (
        // Keeps a reverse proxy from holding events back.
        [("x-accel-buffering", "no")],
        Sse::new(events).keep_alive(KeepAlive::default()),
    )
}
