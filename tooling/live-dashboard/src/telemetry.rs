//! Silver's data flow, from `silver_telemetry`: its `silver_observe_wire`
//! datagrams arrive over UDP and leave as one update a second. Decoded here,
//! not in the browser, because the feed also carries peer addresses.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::time::Duration;

use serde::Serialize;
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout};

use crate::state::Hub;

const MAGIC: u32 = 0x4f56_4c53;
const VERSION: u16 = 1;
/// A second's datagrams come in one burst; this much quiet ends it.
const QUIET: Duration = Duration::from_millis(30);
/// Silence after which the feed counts as gone.
const STALE: Duration = Duration::from_secs(5);
const TIMING: u8 = 2;
const P2P: [&str; 2] = ["P2pBytesRecv", "P2pBytesSent"];

/// The last second of Silver.
#[derive(Debug, Default, Serialize, PartialEq)]
struct Second {
    /// Unix seconds.
    t: f64,
    /// `{consumer}-{producer}-{message}` to messages, median queue wait and
    /// median handler time, both in milliseconds. Only pairs with traffic.
    pairs: BTreeMap<String, (u64, Option<f64>, Option<f64>)>,
    /// Share of the second each tile was busy.
    busy: BTreeMap<String, f64>,
    /// Bytes per second in and out.
    p2p: [Option<f64>; 2],
}

/// Little-endian fields in order; `None` past the end.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.bytes(N)?.try_into().ok()
    }
    fn u8(&mut self) -> Option<u8> {
        self.array().map(u8::from_le_bytes)
    }
    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_le_bytes)
    }
    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }
    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_le_bytes)
    }
    fn name(&mut self) -> Option<String> {
        let len = self.u8()?;
        Some(String::from_utf8_lossy(self.bytes(len.into())?).into_owned())
    }
}

#[derive(Default)]
struct Decoder {
    boot: u64,
    sources: HashMap<u16, (u8, String)>,
    /// `(source, counter)` of each of [`P2P`].
    p2p_at: [Option<(u16, u32)>; 2],
    p2p: [Option<u64>; 2],
    /// `p2p`, and when, as of the last finished second.
    before: Option<(f64, [Option<u64>; 2])>,
    pending: Option<Second>,
}

impl Decoder {
    /// Takes in one datagram; `None` if it is not one, or is cut short.
    fn read(&mut self, datagram: &[u8]) -> Option<()> {
        let mut r = Reader(datagram);
        if r.u32()? != MAGIC || r.u16()? != VERSION {
            return None;
        }
        let kind = r.u16()?;
        let (_instance, boot, _seq, ts) = (r.u64()?, r.u64()?, r.u64()?, r.u64()?);
        if boot != self.boot {
            // A restarted node: every id means something else.
            *self = Self {
                boot,
                ..Self::default()
            };
        }
        match kind {
            1 => {
                for _ in 0..r.u16()? {
                    let (id, class, name) = (r.u16()?, r.u8()?, r.name()?);
                    self.sources.insert(id, (class, name));
                }
            }
            2 => {
                let (source, count, first) = (r.u16()?, r.u16()?, r.u32()?);
                if self.sources.get(&source)?.1 != "network" {
                    return Some(());
                }
                for i in 0..u32::from(count) {
                    let name = r.name()?;
                    if let Some(dir) = P2P.iter().position(|p| *p == name) {
                        self.p2p_at[dir] = Some((source, first + i));
                    }
                }
            }
            4 => {
                let (source, count, first) = (r.u16()?, r.u16()?, r.u32()?);
                for i in 0..u32::from(count) {
                    self.counter(source, first + i, r.u64()?);
                }
            }
            13 => {
                let (source, count, _) = (r.u16()?, r.u16()?, r.u32()?);
                for _ in 0..count {
                    let (at, _, value) = (r.u32()?, r.u32()?, r.u64()?);
                    self.counter(source, at, value);
                }
            }
            5 => {
                let count = r.u16()?;
                r.bytes(6)?;
                for _ in 0..count {
                    let source = r.u16()?;
                    r.bytes(6)?;
                    let (busy, total, _, _) = (r.u64()?, r.u64()?, r.u64()?, r.u64()?);
                    if let Some((_, name)) = self.sources.get(&source)
                        && total > 0
                    {
                        let share = busy as f64 / total as f64;
                        let name = name.clone();
                        self.second(ts).busy.insert(name, share);
                    }
                }
            }
            6 => {
                let count = r.u16()?;
                r.bytes(6)?;
                for _ in 0..count {
                    let (source, channel) = (r.u16()?, r.u8()?);
                    r.bytes(5)?;
                    let (seen, p50, _, _) = (r.u64()?, r.u64()?, r.u64()?, r.u64()?);
                    let Some((TIMING, name)) = self.sources.get(&source) else {
                        continue;
                    };
                    // The rest time Silver's shared buffers, not messages
                    // between two tiles, or the telemetry program itself.
                    if seen == 0 || name.starts_with("tcache-") || name.starts_with("Trace") {
                        continue;
                    }
                    let name = name.clone();
                    let pair = self.second(ts).pairs.entry(name).or_default();
                    let ms = Some(p50 as f64 / 1e6);
                    if channel == 0 {
                        (pair.0, pair.1) = (seen, ms);
                    } else {
                        pair.2 = ms;
                    }
                }
            }
            _ => {}
        }
        Some(())
    }

    fn counter(&mut self, source: u16, at: u32, value: u64) {
        for dir in 0..2 {
            // u64::MAX marks an unused slot.
            if self.p2p_at[dir] == Some((source, at)) && value != u64::MAX {
                self.p2p[dir] = Some(value);
            }
        }
    }

    fn second(&mut self, ts: u64) -> &mut Second {
        self.pending.get_or_insert_with(|| Second {
            t: ts as f64 / 1e9,
            ..Second::default()
        })
    }

    /// The second just received, if one was.
    fn finish(&mut self) -> Option<Second> {
        let mut second = self.pending.take()?;
        if let Some((t, before)) = self.before
            && second.t > t
        {
            for (rate, (now, then)) in second.p2p.iter_mut().zip(self.p2p.iter().zip(before)) {
                *rate = now
                    .zip(then)
                    .map(|(now, then)| now.saturating_sub(then) as f64 / (second.t - t));
            }
        }
        self.before = Some((second.t, self.p2p));
        Some(second)
    }
}

pub async fn follow(listen: SocketAddr, hub: Hub) -> anyhow::Result<()> {
    let socket = UdpSocket::bind(listen).await?;
    let mut decoder = Decoder::default();
    let mut buf = vec![0; 65536];
    let mut heard = Instant::now();
    let mut live = false;
    loop {
        match timeout(QUIET, socket.recv(&mut buf)).await {
            Ok(received) => {
                if decoder.read(&buf[..received?]).is_some() {
                    heard = Instant::now();
                }
            }
            Err(_quiet) => {
                if let Some(second) = decoder.finish() {
                    live = true;
                    hub.publish("silver", serde_json::to_value(second)?);
                } else if live && heard.elapsed() > STALE {
                    live = false;
                    hub.publish("silver", serde_json::Value::Null);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn datagram(kind: u16, ts: u64, boot: u64, payload: &[&[u8]]) -> Vec<u8> {
        let mut d = MAGIC.to_le_bytes().to_vec();
        d.extend(VERSION.to_le_bytes());
        d.extend(kind.to_le_bytes());
        for field in [9, boot, 0, ts] {
            d.extend(field.to_le_bytes());
        }
        d.extend(payload.concat());
        d
    }

    fn named(id: u16, class: u8, name: &str) -> Vec<u8> {
        let head = id.to_le_bytes();
        [&head[..], &[class, name.len() as u8], name.as_bytes()].concat()
    }

    fn timing(source: u16, channel: u8, count: u64, p50: u64) -> Vec<u8> {
        let mut e = source.to_le_bytes().to_vec();
        e.extend([channel, 0, 0, 0, 0, 0]);
        for v in [count, p50, p50, p50] {
            e.extend(v.to_le_bytes());
        }
        e
    }

    fn sources(boot: u64) -> Vec<u8> {
        let list = [
            named(1, 0, "network"),
            named(2, TIMING, "Controller-NetworkTile-GossipMsgIn"),
            named(3, TIMING, "tcache-write-network_ingress"),
            named(4, 3, "NetworkTile"),
        ];
        datagram(1, 0, boot, &[&4u16.to_le_bytes(), &list.concat()])
    }

    fn sent(boot: u64, ts: u64, bytes: u64) -> Vec<u8> {
        let head = [1u16.to_le_bytes(), 1u16.to_le_bytes()].concat();
        datagram(
            13,
            ts,
            boot,
            &[
                &head,
                &[0; 4],
                &7u32.to_le_bytes(),
                &[0; 4],
                &bytes.to_le_bytes(),
            ],
        )
    }

    #[test]
    fn a_second_is_put_together_from_its_datagrams() {
        let mut d = Decoder::default();
        d.read(&sources(1)).unwrap();
        let head = [1u16.to_le_bytes(), 1u16.to_le_bytes()].concat();
        d.read(&datagram(
            2,
            0,
            1,
            &[&head, &7u32.to_le_bytes(), &[12], b"P2pBytesSent"],
        ))
        .unwrap();
        let mut last = None;
        for (ts, bytes) in [(1_000_000_000, 500), (3_000_000_000, 2500)] {
            d.read(&sent(1, ts, bytes)).unwrap();
            let busy: Vec<u8> = [25u64, 100, 0, 0]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect();
            let tile = [&4u16.to_le_bytes()[..], &[0; 6], &busy].concat();
            d.read(&datagram(5, ts, 1, &[&1u16.to_le_bytes(), &[0; 6], &tile]))
                .unwrap();
            let entries = [
                timing(2, 0, 40, 2_000_000),
                timing(2, 1, 40, 5_000),
                timing(3, 0, 9, 1),
            ];
            d.read(&datagram(
                6,
                ts,
                1,
                &[&3u16.to_le_bytes(), &[0; 6], &entries.concat()],
            ))
            .unwrap();
            last = d.finish();
        }
        let pair = "Controller-NetworkTile-GossipMsgIn".to_owned();
        let expected = Second {
            t: 3.0,
            pairs: BTreeMap::from([(pair, (40, Some(2.0), Some(0.005)))]),
            busy: BTreeMap::from([("NetworkTile".to_owned(), 0.25)]),
            p2p: [None, Some(1000.0)],
        };
        assert_eq!(last, Some(expected));
        assert_eq!(d.finish(), None);
    }

    #[test]
    fn a_restart_forgets_ids_and_a_cut_datagram_is_refused() {
        let mut d = Decoder::default();
        d.read(&sources(1)).unwrap();
        assert_eq!(d.sources.len(), 4);
        d.read(&sent(2, 0, 1)).unwrap();
        assert!(d.sources.is_empty());
        let whole = sources(2);
        assert_eq!(d.read(&whole[..whole.len() - 1]), None);
        assert_eq!(d.read(b"not a datagram of this kind"), None);
    }
}
