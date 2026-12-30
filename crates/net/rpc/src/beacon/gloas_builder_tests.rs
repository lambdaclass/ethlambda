//! `produceBlockV4` against the builders its request names, driven through the
//! router with fake builders on local ports.

use std::time::Duration;

use axum::response::{IntoResponse as _, Response};
use ethlambda_types::beacon::{
    builder::{BuilderConfig, BuilderEntry, BuilderRequestAuth, SignedBuilderRequestAuth},
    primitives::KzgCommitment,
};

use super::super::{BidRules, FeeRecipientSource, check_requested_bid};
use super::*;
use crate::beacon::{
    builder_flow::breaker::FallbackThresholds,
    builder_warmup::warm,
    gloas_builder::{
        GloasBuilders,
        fake_builder::{FakeBuilder, reaching_private_builders},
    },
};

const RECIPIENT: u8 = 0xcc;

/// A node that can take bids for [`SLOT`]: the proposer's fee recipient and
/// the parent payload are known.
fn world() -> World {
    let world = World::proposing();
    world.prepare_proposer(address(RECIPIENT));
    world.reveal_parent_payload();
    world
}

/// An entry that accepts any builder, counts any payment and weighs its bid
/// like the local build.
fn entry(url: &str) -> BuilderEntry {
    BuilderEntry {
        url: url.as_bytes().to_vec().try_into().unwrap(),
        auth: SignedBuilderRequestAuth {
            message: BuilderRequestAuth {
                data: b"builder.example.com".to_vec().try_into().unwrap(),
                slot: SLOT,
            },
            signature: BlsSignature([0x5a; 96]),
        },
        builder_pubkeys: Default::default(),
        max_execution_payment: u64::MAX,
        min_bid: 0,
        builder_boost_factor: 100,
    }
}

fn config_of(entries: Vec<BuilderEntry>) -> String {
    serde_json::to_string(&BuilderConfig {
        min_bid: 0,
        builder_boost_factor: 100,
        builders: entries.try_into().unwrap(),
    })
    .unwrap()
}

/// `bid` changed by `edit` and signed again by its builder.
fn edited(
    world: &World,
    bid: &SignedExecutionPayloadBid,
    edit: impl FnOnce(&mut ExecutionPayloadBid),
) -> SignedExecutionPayloadBid {
    let mut message = bid.message.clone();
    edit(&mut message);
    let domain = get_domain(&world.prepared().state, DOMAIN_BEACON_BUILDER, None);
    let signature = sign_as_builder(compute_signing_root(message.hash_tree_root(), domain));
    SignedExecutionPayloadBid { message, signature }
}

fn json_answer(bid: &SignedExecutionPayloadBid) -> Response {
    axum::Json(serde_json::json!({ "version": "gloas", "data": bid })).into_response()
}

async fn builder_of(bid: &SignedExecutionPayloadBid) -> FakeBuilder {
    let bid = bid.clone();
    FakeBuilder::start(Duration::ZERO, move || json_answer(&bid)).await
}

async fn produce_with(
    world: &World,
    engine: &FakeEngine,
    builders: GloasBuilders,
    entries: Vec<BuilderEntry>,
) -> Reply {
    let app = world.app(Some(engine)).layer(Extension(builders));
    let reply = send(
        &app,
        produce_request(world, true, &config_of(entries), false),
    )
    .await;
    assert_eq!(
        reply.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    reply
}

async fn produce_asking(world: &World, engine: &FakeEngine, entries: Vec<BuilderEntry>) -> Reply {
    produce_with(world, engine, reaching_private_builders(), entries).await
}

fn builder_url(reply: &Reply) -> Option<&str> {
    let url = reply.headers.get("eth-builder-url")?;
    Some(url.to_str().unwrap())
}

#[tokio::test]
async fn a_requested_bid_worth_more_than_the_local_payload_is_built_on_and_names_its_builder() {
    let world = world();
    let engine = fake_engine(GWEI, false).await;
    let bid = world.bid(5, address(RECIPIENT));
    let builder = builder_of(&bid).await;
    let entry = entry(&builder.url);

    let reply = produce_asking(&world, &engine, vec![entry.clone()]).await;

    assert_eq!(produced_block_bid(&reply), bid.message);
    assert_eq!(builder_url(&reply), Some(builder.url.as_str()));
    assert_eq!(reply.headers["eth-execution-payload-included"], "false");
    assert_eq!(
        reply.headers["eth-execution-payload-value"],
        (5 * GWEI).to_string().as_str()
    );

    // What the builder was asked, as builder-specs has it.
    let seen = builder.seen();
    assert_eq!(seen.len(), 1);
    let prepared = world.prepared();
    let proposer = prepared.state.validator(prepared.proposer).unwrap().pubkey;
    assert_eq!(
        seen[0].path,
        format!(
            "/eth/v1/builder/execution_payload_bid/{SLOT}/0x{}/0x{}/0x{}",
            hex::encode(prepared.inputs.head_block_hash.0),
            hex::encode(prepared.head_root.0),
            hex::encode(proposer.0),
        )
    );
    assert_eq!(seen[0].headers["eth-consensus-version"], "gloas");
    assert_eq!(seen[0].headers["content-type"], "application/json");
    assert_eq!(seen[0].headers["x-timeout-ms"], "10000");
    let sent_at = seen[0].headers["date-milliseconds"].to_str().unwrap();
    assert!(sent_at.parse::<u64>().unwrap() > 1_600_000_000_000);
    // The auth, byte for byte what the validator client signed.
    assert_eq!(seen[0].body, serde_json::to_value(&entry.auth).unwrap());
    // Requested, so nobody's but this proposal's.
    assert!(
        world
            .market
            .bids_for(SLOT, prepared.head_root, prepared.inputs.head_block_hash)
            .is_empty()
    );
}

#[tokio::test]
async fn a_bid_answered_as_ssz_is_read_when_it_names_its_fork() {
    let world = world();
    let engine = fake_engine(GWEI, false).await;
    let bid = world.bid(5, address(RECIPIENT));
    for (version, taken) in [(Some("gloas"), true), (Some("fulu"), false), (None, false)] {
        let ssz = bid.to_ssz();
        let builder = FakeBuilder::start(Duration::ZERO, move || {
            let mut response =
                ([("content-type", "application/octet-stream")], ssz.clone()).into_response();
            if let Some(version) = version {
                response
                    .headers_mut()
                    .insert("eth-consensus-version", version.parse().unwrap());
            }
            response
        })
        .await;

        let reply = produce_asking(&world, &engine, vec![entry(&builder.url)]).await;

        assert_eq!(!self_built(&reply), taken, "{version:?}");
    }
}

/// Whatever an entry's builder does, the block is produced: here on the local
/// payload, and beside another entry's bid when there is one.
#[tokio::test]
async fn a_builder_that_gives_no_bid_costs_the_block_nothing() {
    let world = world();
    let engine = fake_engine(GWEI, false).await;
    let bid = world.bid(5, address(RECIPIENT));
    let good = builder_of(&bid).await;
    let target = good.url.clone();
    type Answer = Box<dyn Fn() -> Response + Send + Sync>;
    let answers: [(&str, Answer); 6] = [
        (
            "no bid",
            Box::new(|| StatusCode::NO_CONTENT.into_response()),
        ),
        (
            "refused",
            Box::new(|| {
                (StatusCode::BAD_REQUEST, r#"{"code":400,"message":"no"}"#).into_response()
            }),
        ),
        (
            "failed",
            Box::new(|| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        ),
        (
            "redirected",
            Box::new(move || {
                let location = format!("{target}/elsewhere");
                (StatusCode::TEMPORARY_REDIRECT, [("location", location)]).into_response()
            }),
        ),
        ("not a bid", Box::new(|| "{}".into_response())),
        (
            "endless",
            Box::new(|| " ".repeat(1024 * 1024).into_response()),
        ),
    ];
    for (name, answer) in answers {
        let answer = Arc::new(answer);
        let bad = FakeBuilder::start(Duration::ZERO, move || answer()).await;

        let reply = produce_asking(&world, &engine, vec![entry(&bad.url)]).await;
        assert!(self_built(&reply), "{name}");
        assert_eq!(builder_url(&reply), None, "{name}");
        assert_eq!(bad.seen().len(), 1, "{name}");
        // A redirect is not followed.
        assert!(good.seen().is_empty(), "{name}");
    }

    let nobody = entry("http://127.0.0.1:1");
    let reply = produce_asking(&world, &engine, vec![nobody, entry(&good.url)]).await;
    assert_eq!(builder_url(&reply), Some(good.url.as_str()));
}

#[tokio::test]
async fn a_builder_past_the_timeout_is_not_waited_for() {
    let world = world();
    let engine = fake_engine(GWEI, false).await;
    let bid = world.bid(5, address(RECIPIENT));
    let slow = FakeBuilder::start(Duration::from_secs(60), move || json_answer(&bid)).await;
    let builders = GloasBuilders {
        bid_timeout: Duration::from_millis(100),
        ..reaching_private_builders()
    };

    let started = std::time::Instant::now();
    let reply = produce_with(&world, &engine, builders, vec![entry(&slow.url)]).await;

    assert!(self_built(&reply));
    assert!(started.elapsed() < Duration::from_secs(30));
    assert_eq!(slow.seen()[0].headers["x-timeout-ms"], "100");
}

/// A builder that uses all the time it was given still has its answer read.
#[tokio::test]
async fn an_answer_sent_right_at_the_timeout_is_still_taken() {
    let world = world();
    let engine = fake_engine(GWEI, false).await;
    let bid = world.bid(5, address(RECIPIENT));
    let given = Duration::from_millis(200);
    let punctual = FakeBuilder::start(given, move || json_answer(&bid)).await;
    let builders = GloasBuilders {
        bid_timeout: given,
        ..reaching_private_builders()
    };

    let reply = produce_with(&world, &engine, builders, vec![entry(&punctual.url)]).await;

    assert_eq!(punctual.seen()[0].headers["x-timeout-ms"], "200");
    assert!(!self_built(&reply));
}

/// The slot's cutoff bounds the wait whatever `--builder-bid-timeout` allows,
/// the builder is told so, and past it none is asked. The test clock is a
/// second or more into the slot.
#[tokio::test]
async fn no_bid_is_waited_for_past_the_slots_cutoff() {
    let world = world();
    let engine = fake_engine(GWEI, false).await;
    let bid = world.bid(5, address(RECIPIENT));
    let builder = builder_of(&bid).await;
    let cut_at = |cutoff_bps| GloasBuilders {
        cutoff_bps,
        ..reaching_private_builders()
    };

    // Six seconds into the slot, with ten allowed.
    let reply = produce_with(&world, &engine, cut_at(5_000), vec![entry(&builder.url)]).await;
    assert!(!self_built(&reply));
    let given = builder.seen()[0].headers["x-timeout-ms"].clone();
    let given: u64 = given.to_str().unwrap().parse().unwrap();
    assert!(given < 5_000, "{given}");

    // Half a second into the slot, which has passed.
    let reply = produce_with(&world, &engine, cut_at(417), vec![entry(&builder.url)]).await;
    assert!(self_built(&reply));
    assert_eq!(builder.seen().len(), 1);
}

/// A local payload that asks to override the builders is built on whatever
/// they bid, so the block does not wait to hear it.
#[tokio::test]
async fn a_local_override_ends_the_wait_for_bids() {
    let world = world();
    let engine = fake_engine(GWEI, true).await;
    let bid = world.bid(5, address(RECIPIENT));
    let slow = FakeBuilder::start(Duration::from_secs(60), move || json_answer(&bid)).await;
    let builders = GloasBuilders {
        bid_timeout: Duration::from_secs(60),
        ..reaching_private_builders()
    };

    let started = std::time::Instant::now();
    let reply = produce_with(&world, &engine, builders, vec![entry(&slow.url)]).await;

    assert!(self_built(&reply));
    assert!(started.elapsed() < Duration::from_secs(30));
}

/// The connection opened ahead of the slot carries the bid request.
#[tokio::test]
async fn a_warmed_builder_is_asked_over_the_connection_already_open() {
    let world = world();
    let engine = fake_engine(GWEI, false).await;
    let builder = builder_of(&world.bid(5, address(RECIPIENT))).await;
    let builders = reaching_private_builders();
    builders
        .warm_ups
        .note(builder.url.as_bytes(), SLOT, SLOT - 1);

    warm(&builders, SLOT).await;
    assert_eq!(builder.seen()[0].path, "/eth/v1/builder/status");

    let reply = produce_with(&world, &engine, builders, vec![entry(&builder.url)]).await;
    assert!(!self_built(&reply));
    assert_eq!(builder.seen().len(), 2);
    assert_eq!(builder.connections(), 1);
}

/// [`world`] on a chain where the test builder withheld the payloads of the
/// `count` slots before the head.
fn world_with_withheld(count: u64) -> World {
    let mut state = chain_state();
    let BeaconState::Gloas(inner) = &mut state else {
        unreachable!("built as gloas")
    };
    for slot in HEAD_SLOT - count..HEAD_SLOT {
        // The previous epoch's slots are the first half of the list.
        let payment = &mut inner.builder_pending_payments[slot as usize];
        payment.weight = u64::MAX;
        payment.withdrawal.amount = 1;
        payment.withdrawal.builder_index = 0;
    }
    let world = World::build(chain_config(), state, SLOT);
    world.prepare_proposer(address(RECIPIENT));
    world.reveal_parent_payload();
    world
}

/// A builder that withheld a payload is not built on, though it is asked (which
/// builder a URL is shows only in its bid), unless the slot would have no block
/// at all. The breaker, which trips on many, keeps out every builder.
#[tokio::test]
async fn a_builder_that_withheld_a_payload_is_built_on_only_as_a_last_resort() {
    let engine = fake_engine(GWEI, false).await;
    let wary = || GloasBuilders {
        fallback: FallbackThresholds::DEFAULT,
        ..reaching_private_builders()
    };
    for (withheld, asked) in [(0, true), (1, true), (9, false)] {
        let world = world_with_withheld(withheld);
        let bid = world.bid(5, address(RECIPIENT));
        let builder = builder_of(&bid).await;
        let entries = vec![entry(&builder.url)];

        let reply = produce_with(&world, &engine, wary(), entries.clone()).await;
        assert_eq!(self_built(&reply), withheld > 0, "{withheld} withheld");
        assert_eq!(!builder.seen().is_empty(), asked, "{withheld} withheld");

        // The same bid from gossip.
        world.prime_bid(&bid);
        let reply = produce_with(&world, &engine, wary(), Vec::new()).await;
        assert_eq!(self_built(&reply), withheld > 0, "{withheld} withheld");
        let reply = produce_with(&world, &dead_engine(), wary(), Vec::new()).await;
        assert_eq!(produced_block_bid(&reply), bid.message);
    }
}

/// The rules a requested bid is held to, each by its label. The signature is
/// the one gossip checks on a pooled bid and nothing else checks on this one.
#[test]
fn a_requested_bid_breaking_any_rule_is_refused() {
    let world = world();
    let prepared = world.prepared();
    let fee_recipient = (address(RECIPIENT), FeeRecipientSource::Prepared);
    let rules = BidRules::of(&world.market, fee_recipient, &prepared).expect("bids can be taken");
    let bid = world.bid(5, address(RECIPIENT));
    let check = |entry: &BuilderEntry, bid: &SignedExecutionPayloadBid| {
        check_requested_bid(&rules, &world.config, &prepared, entry, bid)
    };
    let any = entry("http://builder.example.com");
    let naming = |pubkeys: Vec<BlsPubkey>| BuilderEntry {
        builder_pubkeys: pubkeys.try_into().unwrap(),
        ..any.clone()
    };
    let stranger = BlsPubkey([7; 48]);

    assert_eq!(check(&any, &bid), Ok(()));
    assert_eq!(
        check(&naming(vec![stranger, builder_pubkey()]), &bid),
        Ok(())
    );
    assert_eq!(check(&naming(vec![stranger]), &bid), Err("builder_pubkey"));

    let mut forged = bid.clone();
    forged.message.value += 1;
    assert_eq!(check(&any, &forged), Err("signature"));

    type Edit = Box<dyn FnOnce(&mut ExecutionPayloadBid)>;
    let max_blobs = world
        .config
        .max_blobs_per_block(compute_epoch_at_slot(SLOT)) as usize;
    let cases: [(&str, Edit); 9] = [
        (
            "parent_hash",
            Box::new(|bid| bid.parent_block_hash = H256::repeat_byte(9)),
        ),
        (
            "prev_randao",
            Box::new(|bid| bid.prev_randao = H256::repeat_byte(9)),
        ),
        (
            "fee_recipient",
            Box::new(|bid| bid.fee_recipient = address(9)),
        ),
        ("gas_limit", Box::new(|bid| bid.gas_limit += 1_000)),
        (
            "too_many_blobs",
            Box::new(move |bid| {
                bid.blob_kzg_commitments = vec![KzgCommitment([5; 48]); max_blobs + 1]
                    .try_into()
                    .unwrap()
            }),
        ),
        (
            "not_includable",
            Box::new(|bid| bid.parent_block_root = H256::repeat_byte(9)),
        ),
        ("not_includable", Box::new(|bid| bid.slot += 1)),
        // No such builder, and more than the builder holds.
        ("not_includable", Box::new(|bid| bid.builder_index = 1)),
        ("not_includable", Box::new(|bid| bid.value = u64::MAX)),
    ];
    for (reason, edit) in cases {
        assert_eq!(check(&any, &edited(&world, &bid, edit)), Err(reason));
    }
}

#[tokio::test]
async fn a_requested_bid_with_a_forged_signature_never_reaches_a_block() {
    let world = world();
    let engine = fake_engine(GWEI, false).await;
    let mut bid = world.bid(5, address(RECIPIENT));
    bid.message.value += 1;
    let builder = builder_of(&bid).await;

    let reply = produce_asking(&world, &engine, vec![entry(&builder.url)]).await;

    assert_eq!(builder.seen().len(), 1);
    assert!(self_built(&reply));
}

/// The entry's own terms decide for its bid: its floor, its factor, and how
/// much of the execution payment counts, which is also the value reported.
#[tokio::test]
async fn a_requested_bid_competes_under_its_entrys_terms() {
    let world = world();
    let engine = fake_engine(4 * GWEI, false).await;
    // 3 gwei on chain and 4 beside it, against 4 gwei locally.
    let bid = edited(&world, &world.bid(3, address(RECIPIENT)), |bid| {
        bid.execution_payment = 4;
    });
    let builder = builder_of(&bid).await;
    let any = entry(&builder.url);
    let cases = [
        ("the whole payment", any.clone(), Some(7)),
        (
            "a capped payment that still wins",
            BuilderEntry {
                max_execution_payment: 2,
                ..any.clone()
            },
            Some(5),
        ),
        (
            "a capped payment that ties",
            BuilderEntry {
                max_execution_payment: 1,
                ..any.clone()
            },
            None,
        ),
        (
            "its floor, on the capped total",
            BuilderEntry {
                max_execution_payment: 2,
                min_bid: 6,
                ..any.clone()
            },
            None,
        ),
        (
            "its factor",
            BuilderEntry {
                builder_boost_factor: 50,
                ..any
            },
            None,
        ),
    ];
    for (name, entry, value) in cases {
        let reply = produce_asking(&world, &engine, vec![entry]).await;
        assert_eq!(self_built(&reply), value.is_none(), "{name}");
        if let Some(value) = value {
            assert_eq!(
                reply.headers["eth-execution-payload-value"],
                (value * GWEI).to_string().as_str(),
                "{name}"
            );
        }
    }
}

/// Requested and pooled bids compete in one selection, and only a requested
/// winner names a builder to hand the block to.
#[tokio::test]
async fn requested_and_pooled_bids_compete() {
    for (requested, pooled) in [(5, 6), (6, 5), (6, 6)] {
        let world = world();
        let engine = fake_engine(GWEI, false).await;
        let builder = builder_of(&world.bid(requested, address(RECIPIENT))).await;
        world.prime_bid(&world.bid(pooled, address(RECIPIENT)));

        let reply = produce_asking(&world, &engine, vec![entry(&builder.url)]).await;

        assert_eq!(produced_block_bid(&reply).value, requested.max(pooled));
        let expected = (requested >= pooled).then_some(builder.url.as_str());
        assert_eq!(
            builder_url(&reply),
            expected,
            "{requested} against {pooled}"
        );
    }
}

#[tokio::test]
async fn a_failed_local_build_falls_back_to_a_requested_bid() {
    let world = world();
    let bid = world.bid(5, address(RECIPIENT));
    let builder = builder_of(&bid).await;

    let reply = produce_asking(&world, &dead_engine(), vec![entry(&builder.url)]).await;

    assert_eq!(produced_block_bid(&reply), bid.message);
    assert_eq!(builder_url(&reply), Some(builder.url.as_str()));
}

/// No builder hears of a proposal that could not use its bid.
#[tokio::test]
async fn builders_are_left_alone_when_no_bid_could_be_used() {
    let engine = fake_engine(GWEI, false).await;
    let ready = world();
    let builder = builder_of(&ready.bid(5, address(RECIPIENT))).await;
    let asked = entry(&builder.url);

    // The auth is another slot's.
    let mut stale = asked.clone();
    stale.auth.message.slot = SLOT - 1;
    assert!(self_built(
        &produce_asking(&ready, &engine, vec![stale]).await
    ));

    // No fee recipient to hold a bid to.
    let unprepared = World::proposing();
    unprepared.reveal_parent_payload();
    let reply = produce_asking(&unprepared, &engine, vec![asked.clone()]).await;
    assert!(self_built(&reply));

    // Private addresses are refused unless the operator allows them.
    let guarded = GloasBuilders {
        egress: Default::default(),
        ..reaching_private_builders()
    };
    assert!(self_built(
        &produce_with(&ready, &engine, guarded, vec![asked.clone()]).await
    ));
    assert!(builder.seen().is_empty());

    // Asked twice under one auth, the builder hears once.
    let reply = produce_asking(&ready, &engine, vec![asked.clone(), asked]).await;
    assert!(!self_built(&reply));
    assert_eq!(builder.seen().len(), 1);
}
