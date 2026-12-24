# heap-profile

Turns a heap dump from ethlambda's metrics server into a pprof profile or a
flamegraph, on your machine rather than in the node.

A node started with `--enable-heap-profiling` answers
`GET /debug/jemalloc/heap` with jemalloc's raw `heap_v2` dump: sampled stacks of return addresses and the process's memory map. It
does no symbolization or encoding of its own. This tool does both, reading
symbols from the `ethlambda` binary file that produced the dump.

## Usage

```bash
# From the repository root: every step reads or writes the current directory.

# 1. Take a dump (Linux nodes started with --enable-heap-profiling only),
#    keeping the headers for the node's build ID.
curl -D headers.txt -o heap.txt http://<node>:5054/debug/jemalloc/heap
grep -i '^x-ethlambda-build-id' headers.txt

# 2. Get the exact binary that wrote it, e.g. from the node's image.
docker create --name ethlambda-bin ghcr.io/lambdaclass/ethlambda:<tag>
docker cp ethlambda-bin:/usr/local/bin/ethlambda ./ethlambda
docker rm ethlambda-bin

# 3. Convert, checking the binary against the node's build ID.
cargo run --manifest-path tooling/heap-profile/Cargo.toml --release -- flamegraph heap.txt --binary ./ethlambda --build-id <id> -o heap.svg
cargo run --manifest-path tooling/heap-profile/Cargo.toml --release -- pprof heap.txt --binary ./ethlambda --build-id <id> -o heap.pb.gz
go tool pprof -http=: heap.pb.gz   # or upload to pprof.me / Speedscope
```

The binary has to be the same build as the node's, and jemalloc's `heap_v2`
dump does not say which build that is. Two checks stand in:

- Always, the layout: the dump's memory map says which pages each of the
  binary's loaded segments took, and the binary's segments have to fit them.
  That catches a build whose segments fall on other pages, as another
  version, profile or feature set usually does, but not a rebuild whose
  segments land on the same pages, as after a small change.
- With `--build-id`, the identity: the node sends its binary's GNU build ID
  as the `X-Ethlambda-Build-Id` response header (when the binary has one), and
  the binary's own build ID has to equal it. Only a checked build ID is
  written into the pprof profile.

The binary is matched to the map by file name; when the names differ, pass
the path the map lists with `--mapped-as /usr/local/bin/ethlambda`. Paths are
compared as bytes, so neither has to be UTF-8.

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
in the node, libp2p's included. This crate declares its own `[workspace]`, so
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
