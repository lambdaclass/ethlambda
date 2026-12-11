# heap-profile

Turns a heap dump from ethlambda's metrics server into a pprof profile or a
flamegraph, on your machine rather than in the node.

The node answers `GET /debug/jemalloc/heap` with jemalloc's raw `heap_v2`
dump: sampled stacks of return addresses and the process's memory map. It
does no symbolization or encoding of its own. This tool does both, reading
symbols from the `ethlambda` binary file that produced the dump.

## Usage

```bash
# 1. Take a dump (Linux nodes only; jemalloc profiling is on by default).
curl -o heap.txt http://<node>:5054/debug/jemalloc/heap

# 2. Get the exact binary that wrote it, e.g. from the node's image.
docker create --name ethlambda-bin ghcr.io/lambdaclass/ethlambda:<tag>
docker cp ethlambda-bin:/usr/local/bin/ethlambda ./ethlambda
docker rm ethlambda-bin

# 3. Convert.
cargo run --release -- flamegraph heap.txt --binary ./ethlambda -o heap.svg
cargo run --release -- pprof heap.txt --binary ./ethlambda -o heap.pb.gz
go tool pprof -http=: heap.pb.gz   # or upload to pprof.me / Speedscope
```

The binary has to be the same build as the node's. A different one is
refused: the dump's memory map says where each of the binary's segments was
loaded, and another build's segments do not fit it. The binary is matched to
the map by file name; when the names differ, pass the path the map lists with
`--mapped-as /usr/local/bin/ethlambda`.

Release binaries keep their symbol table but not debug info, so frames name
functions without inlined callers or line numbers. A `release-fast` build
(line tables) gives both.

Only frames in `ethlambda` itself are named; frames in shared libraries (libc,
the dynamic loader) show as `library+offset`.

`jeprof` (shipped with jemalloc) also reads the dump, if you prefer it.

## Why a separate workspace

Converting in the node took `jemalloc_pprof`, whose `pprof_util` turns on
prost's `no-recursion-limit` feature. Cargo unifies features across
everything built together, so that changed protobuf decoding for every crate
in the node, the Waggle codec's included. This crate declares its own `[workspace]`, so
it is never built together with the node, and the node's
`make prost-limit-check` refuses the flag anywhere in its own graph. Nothing
here decodes protobuf it did not write.

## Development

```bash
cargo test --locked                 # the end-to-end tests run on Linux only
cargo clippy --locked --all-targets -- -D warnings
```

CI runs both in the `tooling` job. The lockfile follows the repository's
publish-age cooldown (`make cooldown-check`).
