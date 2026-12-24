.PHONY: help fmt lint inert-paths-check prost-limit-check git-deps-check bench update cooldown-check update-cargo-lock check-cargo-lock docker-build shadow-build shadow-docker-build run-devnet test test-consensus test-node test-beacon test-beacon-mainnet test-beacon-minimal test-beacon-altered consensus-spec-tests cryptography-specs docs docs-deps docs-serve slashing-protection-interchange-tests

help: ## 📚 Show help for each of the Makefile recipes
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-30s\033[0m %s\n", $$1, $$2}'

fmt: ## 🎨 Format all code using rustfmt
	cargo fmt --all

lint: inert-paths-check prost-limit-check git-deps-check ## 🔍 Run clippy on all workspace crates
	cargo clippy --locked --workspace --all-targets -- -D warnings
	# The spectests are `test = false` (stale leanSpec fixtures), which
	# `--all-targets` skips: lint them by name so they keep compiling
	cargo clippy --locked --workspace --test forkchoice_spectests --test signature_spectests --test stf_spectests --test ssz_spectests --test interchange_vectors -- -D warnings
	# Storage alone, with its `rocksdb` feature off: in a workspace build the
	# binary turns the feature on, so a test that needs it would pass above
	# and break a plain `cargo test -p ethlambda-storage`. Same as CI's Lint
	cargo clippy --locked -p ethlambda-storage --all-targets -- -D warnings

# The docs-only CI skip (.github/actions/detect-changes) assumes no build or test
# reads the paths it treats as inert: docs/, theme/, book.toml, Markdown files,
# .claude/, LICENSE and .gitignore. This checks the compile-time half of that: it
# fails if an `include_str!` or `include_bytes!` names one of them. CI's Lint job
# runs this target too.
#
# - Every tracked `.rs` file (`git ls-files`), wherever it lives, so a crate
#   added outside crates/ and bin/ is covered too. If git lists none (not a
#   checkout, or git refusing the directory) the check fails rather than read
#   the empty scan as a pass.
# - Each macro line plus the two after it, which catches the form rustfmt
#   produces for a long path: `include_str!(` with the path on the next line. A
#   path assembled further away (`concat!` across many lines) or a file opened
#   at run time still gets past it; docs/development.md ("Docs-only changes
#   skip CI") states the rule for those. A line after the macro that is not its
#   path (a comment naming `docs/`, say) can match too: a false positive, see
#   below.
# - Only the source lines are matched (`grep -h`), not the file name grep would
#   put in front of each, so a `.rs` file that itself lives under a `docs/`
#   directory is not a hit for its own path. The second scan, run only on a
#   hit, adds the names and line numbers back for the message, so the list it
#   prints can also show such a file's lines next to the real hit.
# - The pattern is unanchored on purpose: `docs/` anywhere in a path, even
#   `fixtures/docs/x.ssz`, fails. A false positive fails loudly, while a
#   narrower pattern can miss the real thing, so widen the list rather than
#   anchoring it. Keep it in step with the action's `inert` list.
# - A tracked file grep cannot open (deleted, not yet committed) is reported on
#   stderr and skipped, not a failure: nothing builds it either.
inert-paths-check: ## 🔎 Fail if a crate compiles in a path the docs-only CI skip treats as unread
	@pattern='\.md"|docs/|theme/|book\.toml|\.claude/|LICENSE|\.gitignore'; \
	git ls-files --error-unmatch '*.rs' > /dev/null || { echo "ERROR: git listed no tracked .rs files to scan."; exit 1; }; \
	scan() { git ls-files -z '*.rs' | xargs -0 grep -E -A2 "$$@" -- 'include_(str|bytes)!'; }; \
	if scan -h | grep -E "$$pattern" > /dev/null; then \
		echo "ERROR: these compile in a path .github/actions/detect-changes treats as docs-only."; \
		echo "Take the path off that action's inert list, or stop reading it:"; \
		scan -Hn | grep -E "$$pattern"; \
		exit 1; \
	fi

# Cargo unifies features, so a dependency that changes a decoder's defaults
# changes them for every crate decoding with it. The node keeps these decoders'
# default nesting limits:
# - prost's `no-recursion-limit`: libp2p decodes its handshake and protocol
#   messages with prost. jemalloc_pprof's pprof_util enables it, which is why
#   heap profiles are converted offline by tooling/heap-profile, a workspace of
#   its own.
# - serde_json's `unbounded_depth`: the Beacon API and the checkpoint-sync and
#   engine clients parse JSON from the network.
# `--all-features` resolves the widest graph, which every shipped one is a
# subset of. bin/ethlambda/tests/protobuf_nesting.rs is the behavioral half.
prost-limit-check: ## 🔎 Fail if a dependency lifts a network decoder's nesting limit
	@pattern='prost feature "no-recursion-limit"|serde_json feature "unbounded_depth"'; \
	tree=$$(cargo tree --locked --workspace --all-features --target all -e features) || { echo "ERROR: cargo tree failed."; exit 1; }; \
	if echo "$$tree" | grep -E "$$pattern" > /dev/null; then \
		echo "ERROR: a dependency lifts a network decoder's nesting limit:"; \
		echo "$$tree" | grep -E -o "$$pattern" | sort -u; \
		echo "See who enables it with: cargo tree -e features -i <crate>@<version>"; \
		exit 1; \
	fi

# release-fast: release-grade opt-level to avoid stack overflows during
# signature verification/aggregation, without paying for LTO on every rebuild
#
# The Beacon Chain spec tests have their own target and are not run here: their
# fixtures are a separate multi-gigabyte download, and the suite has to be built
# once per preset. The `--exclude` flags below only divide the halves: the
# beacon target requires the `beacon-spec-tests` feature, so these commands skip
# it without excluding anything.
TEST=cargo test --locked --profile release-fast

# Two halves, one CI job each. The split was first forced by disk: undivided, a
# release-grade build of every test target measured 14 GiB against the 13-14
# GiB a stock runner then had free. Today's hosted runners have a 145 GB root
# disk, so that no longer binds; the halves stay split because they build and
# run in parallel. Both halves build the shared dependency graph, so what the
# split halves is the linked test binaries.
#
# Named once, and `test-node` is the workspace minus this list, so the two are
# exhaustive by construction and a crate added later cannot silently go
# untested. Keep them roughly even by build weight; the boundary means nothing
# else.
CONSENSUS_CRATES=ethlambda-types ethlambda-fork-choice ethlambda-state-transition ethlambda-blockchain ethlambda-crypto ethlambda-ssz-tree

test: test-consensus test-node ## 🧪 Run all tests

test-consensus: leanSpec/fixtures ## 🧪 Run the consensus half of the workspace suite
	$(TEST) $(addprefix -p ,$(CONSENSUS_CRATES))

test-node: leanSpec/fixtures slashing-protection-interchange-tests ## 🧪 Run the node half of the workspace suite
	$(TEST) --workspace $(addprefix --exclude ,$(CONSENSUS_CRATES))
	$(TEST) -p ethlambda-validator --test interchange_vectors

# The spec binary selects its preset at runtime from BEACON_SPEC_PRESET, so both
# presets run off one build of it.
#
# `ethlambda-blockchain` is selected as well, in both targets. Its `--lib` tests
# run in `test-beacon-mainnet` alone, and its light client collection vectors,
# which the release ships for minimal only, in `test-beacon-minimal` (the
# mainnet run of that binary has no case). Cargo resolves features per invocation,
# over the packages it selects, and the two CI jobs share one cache entry that
# only the mainnet job saves (`run-beacon-spec-tests`). Selecting the spec
# suite's package alone resolves the shared dependency graph differently, from
# `libc` up, so the minimal job would rebuild most of it on every run. Both
# targets select the same packages and features, which makes the minimal
# build a subset of the mainnet one. Package-qualified features, since an
# unqualified one would have to exist in both packages.
#
# Selecting both also unifies `ethlambda-blockchain`'s dependency and
# dev-dependency features into the spec suite's build. Today the one feature of
# an ethlambda crate among them is `ethlambda-state-transition/test-utils`,
# which only makes test helpers public; the rest are tokio's. A feature that
# changes what the state transition or the crypto does (a mock, a skipped
# verification) must therefore never be enabled from `ethlambda-blockchain`, or
# the spec suite would run with it and still pass.
BEACON_SPEC_TEST=cargo test -p ethlambda-state-transition -p ethlambda-blockchain --test beacon_spec_tests --test light_client_collection --profile release-fast --features ethlambda-state-transition/beacon-spec-tests,ethlambda-blockchain/beacon-spec-tests

# A run walks its own preset's fixture tree and nothing else; the BLS and KZG
# vectors are a separate, preset-independent download (`cryptography-specs`).
# Hence a target per preset rather than one recipe running both: CI gives each
# its own job, so the two run concurrently and each downloads only the trees
# its preset reads.
test-beacon: test-beacon-mainnet test-beacon-minimal ## 🧪 Run the Beacon Chain spec tests, both presets

# --lib as well, in the same invocation: the BLS and KZG modules keep their
# fixture vectors as unit tests, which are `ignore`d unless `beacon-spec-tests`
# is on, and so do the chain actor's fixture-driven tests
# (`ethlambda-blockchain --lib`). They are preset-independent, so only this
# target runs them. A cargo invocation of their own would select other packages
# and so rebuild most of the dependency graph (see above), for tests that run
# in seconds.
test-beacon-mainnet: consensus-spec-tests cryptography-specs ## 🧪 Run the Beacon Chain spec tests, mainnet preset
	BEACON_SPEC_PRESET=mainnet $(BEACON_SPEC_TEST) --lib

test-beacon-minimal: consensus-spec-tests cryptography-specs ## 🧪 Run the Beacon Chain spec tests, minimal preset
	BEACON_SPEC_PRESET=minimal $(BEACON_SPEC_TEST)

# Same build as the two above, one binary of it. Minimal is the preset with
# every handler, so one run covers them all.
test-beacon-altered: consensus-spec-tests cryptography-specs ## 🧪 Prove the Beacon Chain spec runners fail on altered vectors
	BEACON_SPEC_ALTERED=1 BEACON_SPEC_PRESET=minimal $(subst --test light_client_collection,,$(BEACON_SPEC_TEST))

# Used ONLY to resolve dependency updates: min-publish-age (.cargo/config.toml)
# is nightly-only, everything else runs on the stable toolchain pinned in
# rust-toolchain.toml.
RESOLVER_TOOLCHAIN := nightly-2026-06-21

# Versions published less than 14 days ago are excluded from resolution.
# Resolution done on stable (`cargo add`, plain `cargo update`) is NOT covered;
# this target is the intended path for routine updates. Git dependencies have
# no publish age and are refreshed WITHOUT any cooldown: review their lockfile
# rev changes manually.
update: ## 📦 Update dependencies under the publish-age cooldown (UPDATE_ARGS="-p foo")
	rustup toolchain install $(RESOLVER_TOOLCHAIN) --profile minimal > /dev/null && \
	cargo +$(RESOLVER_TOOLCHAIN) update -Z min-publish-age $(UPDATE_ARGS)

# Stable cargo ignores the cooldown, so a lockfile can pin too-young crates;
# same check as the CI `cooldown` job, without touching the files. A cooldown
# downgrade is annotated with the too-young version's publish date; downgrades
# for other reasons carry no such note and are not flagged.
cooldown-check: ## 🔎 Fail if a lockfile pins crates younger than the publish-age cooldown
	@rustup toolchain install $(RESOLVER_TOOLCHAIN) --profile minimal > /dev/null && \
	status=0; \
	for manifest in Cargo.toml tooling/event-monitor/Cargo.toml tooling/heap-profile/Cargo.toml fuzz/Cargo.toml soundness/Cargo.toml; do \
		if ! out=$$(cargo +$(RESOLVER_TOOLCHAIN) update --dry-run -Z min-publish-age --manifest-path $$manifest 2>&1); then \
			echo "WARNING: publish-age cooldown probe failed for $$manifest:"; echo "$$out" | grep -v "^ *Updating " | head -20; continue; \
		fi; \
		hits=$$(echo "$$out" | grep -E "^ *Downgrading .*published" || true); \
		if [ -n "$$hits" ]; then echo "ERROR: $$manifest pins crates younger than the publish-age cooldown:"; echo "$$hits"; status=1; fi; \
	done; \
	exit $$status

# The lockfiles of the root workspace and of the five standalone ones that
# declare their own [workspace] (fuzz/, soundness/, tooling/event-monitor/,
# tooling/heap-profile/ and tooling/rpc_bench/). `cargo metadata` resolves
# conservatively: it changes only what the manifests no longer match, which
# after a `[workspace.package]` version bump is the `ethlambda-*` entries, and
# upgrades no external crate (for the root lockfile it writes the same file
# `cargo update --workspace` does). For the release version bump only
# (RELEASE.md, step 2): dependency updates go through `make update`, under the
# publish-age cooldown.
update-cargo-lock: ## 📦 Update the Cargo.lock files to match their manifests, upgrading no dependency
	cargo metadata --format-version 1 > /dev/null
	cargo metadata --format-version 1 --manifest-path fuzz/Cargo.toml > /dev/null
	cargo metadata --format-version 1 --manifest-path soundness/Cargo.toml > /dev/null
	cargo metadata --format-version 1 --manifest-path tooling/event-monitor/Cargo.toml > /dev/null
	cargo metadata --format-version 1 --manifest-path tooling/heap-profile/Cargo.toml > /dev/null
	cargo metadata --format-version 1 --manifest-path tooling/rpc_bench/Cargo.toml > /dev/null

# Same lockfiles, read-only: `--locked` fails instead of writing. CI's Lint job
# runs this target.
check-cargo-lock: ## 🔍 Fail if a Cargo.lock file is out of sync with its manifest
	cargo metadata --locked --format-version 1 > /dev/null
	cargo metadata --locked --format-version 1 --manifest-path fuzz/Cargo.toml > /dev/null
	cargo metadata --locked --format-version 1 --manifest-path soundness/Cargo.toml > /dev/null
	cargo metadata --locked --format-version 1 --manifest-path tooling/event-monitor/Cargo.toml > /dev/null
	cargo metadata --locked --format-version 1 --manifest-path tooling/heap-profile/Cargo.toml > /dev/null
	cargo metadata --locked --format-version 1 --manifest-path tooling/rpc_bench/Cargo.toml > /dev/null

# A crate of a git dependency that cargo reads one way while resolving this
# workspace and another way on its own makes `cargo install --locked` fail,
# which no build notices: it is how installing v2.0.0 that way came to fail.
# The script says how that happens and what it compares. It needs the
# dependencies fetched and builds nothing; `make lint` and CI's Lint job run it.
git-deps-check: ## 🔎 Fail if cargo reads a git dependency's crate differently from Cargo.lock
	@python3 .github/scripts/check_git_dependencies.py

BENCH_ARGS ?= synthetic --mock-crypto

bench: ## 🏁 Benchmark block building offline (override BENCH_ARGS to customize)
	cargo run --release --bin ethlambda -- benchmark $(BENCH_ARGS)

GIT_COMMIT=$(shell git rev-parse HEAD)
GIT_BRANCH=$(shell git rev-parse --abbrev-ref HEAD)
DOCKER_TAG?=local

docker-build: ## 🐳 Build the Docker image
	docker build \
		--build-arg GIT_COMMIT=$(GIT_COMMIT) \
		--build-arg GIT_BRANCH=$(GIT_BRANCH) \
		-t ghcr.io/lambdaclass/ethlambda:$(DOCKER_TAG) .
	@echo

shadow-build: ## 👻 Build a Shadow-simulator-compatible binary (single-threaded, no jemalloc)
	./shadow/build.sh cargo build --release --no-default-features --features shadow-integration --bin ethlambda

shadow-docker-build: ## 👻🐳 Build a Shadow-compatible Docker image
	docker build \
		--build-arg GIT_COMMIT=$(GIT_COMMIT) \
		--build-arg GIT_BRANCH=$(GIT_BRANCH) \
		--build-arg SHADOW=1 \
		--build-arg FEATURES=shadow-integration \
		--build-arg NO_DEFAULT_FEATURES=--no-default-features \
		--build-arg LOCKED= \
		-t ghcr.io/lambdaclass/ethlambda:$(DOCKER_TAG)-shadow .
	@echo

LEAN_SPEC_FIXTURES_URL ?= https://github.com/leanEthereum/leanSpec/releases/latest/download/fixtures-prod-scheme.tar.gz
LEAN_SPEC_FIXTURES_SHA_URL ?= $(LEAN_SPEC_FIXTURES_URL).sha256

leanSpec/fixtures:
	tmpdir=$$(mktemp -d); \
	trap 'rm -rf "$$tmpdir"' EXIT; \
	curl -L -f -o "$$tmpdir/fixtures-prod-scheme.tar.gz" "$(LEAN_SPEC_FIXTURES_URL)"; \
	curl -L -f -o "$$tmpdir/fixtures-prod-scheme.tar.gz.sha256" "$(LEAN_SPEC_FIXTURES_SHA_URL)"; \
	expected=$$(cut -d' ' -f1 "$$tmpdir/fixtures-prod-scheme.tar.gz.sha256"); \
	actual=$$(sha256sum "$$tmpdir/fixtures-prod-scheme.tar.gz" | awk '{print $$1}'); \
	if [ "$$expected" != "$$actual" ]; then \
		echo "SHA256 mismatch: expected $$expected, got $$actual" >&2; \
		exit 1; \
	fi; \
	rm -rf leanSpec/fixtures; \
	mkdir -p leanSpec/fixtures; \
	tar -xzf "$$tmpdir/fixtures-prod-scheme.tar.gz" -C leanSpec/fixtures --strip-components=1

# Beacon Chain spec test fixtures, for the `beacon` module of
# crates/blockchain/state_transition.
#
# Pinned rather than tracking the latest release: this fixture tree *is* the
# definition of correctness for that module, so it should move only when we choose
# to move it. The release publishes no checksums for these assets, so unlike the
# leanSpec bundle below there is nothing to verify against.
CONSENSUS_SPEC_TESTS_VERSION ?= v1.7.1
CONSENSUS_SPEC_TESTS_BASE_URL ?= https://github.com/ethereum/consensus-specs/releases/download/$(CONSENSUS_SPEC_TESTS_VERSION)

# Which fixture trees to fetch. A run reads its own preset's tree and nothing
# else, so a CI job pinned to one preset narrows this and skips the other
# preset's tree. `general` is gone from the list: since v1.7.0-alpha.13
# (consensus-specs #5398) its KZG vectors live only in
# ethereum/cryptography-specs, and what is left of it (the BLS suites) ships
# there too (see `cryptography-specs` below).
CONSENSUS_SPEC_TESTS_CONFIGS ?= minimal mainnet

# The stamp is named after the version AND the configs, so changing either names
# a file that does not exist and forces a fresh download. Depending on the
# extracted directories instead would make a bump a silent no-op: they already
# exist, make would consider them up to date, and the suite would go green
# against the old tree while the docs claimed the new version. Nothing in the
# fixtures themselves records which release they came from, so the stamp is the
# only thing that can carry it.
#
# The configs belong in the name for the same reason: the recipe wipes the tree
# before extracting, so a narrowed run leaves the other preset's tree gone, and a
# stamp naming only the version would then mark a partial tree as complete.
# `sort` normalises order and duplicates, so the same set always names one stamp.
empty:=
space:=$(empty) $(empty)
CONSENSUS_SPEC_TESTS_STAMP=consensus-spec-tests/.version-$(CONSENSUS_SPEC_TESTS_VERSION)-$(subst $(space),-,$(sort $(CONSENSUS_SPEC_TESTS_CONFIGS)))

consensus-spec-tests: $(CONSENSUS_SPEC_TESTS_STAMP) ## ⬇️ Download the Beacon Chain spec test fixtures

# The old tree goes first, rather than being extracted over: every tarball
# unpacks to `tests/<name>/...`, so all three land side by side in one directory,
# and unpacking a new version on top of an old one would merge the two, leaving
# cases a release deleted still present and still passing.
$(CONSENSUS_SPEC_TESTS_STAMP):
	@rm -rf consensus-spec-tests
	@mkdir -p consensus-spec-tests
	@for config in $(CONSENSUS_SPEC_TESTS_CONFIGS); do \
		echo "Downloading $$config spec test fixtures ($(CONSENSUS_SPEC_TESTS_VERSION))"; \
		tmpdir=$$(mktemp -d); \
		trap 'rm -rf "$$tmpdir"' EXIT; \
		curl -L -f -o "$$tmpdir/$$config.tar.gz" "$(CONSENSUS_SPEC_TESTS_BASE_URL)/$$config.tar.gz" || exit 1; \
		tar -xzf "$$tmpdir/$$config.tar.gz" -C consensus-spec-tests || exit 1; \
		rm -rf "$$tmpdir"; \
	done
	@touch $@

# BLS and KZG test vectors, split out of consensus-spec-tests' `general` config
# since v1.7.0-alpha.13 (consensus-specs #5398). Preset-independent, so both
# beacon test targets share this one download. Flat layout, one zip:
# `tests/{bls,kzg}/<handler>/<case>/`.
CRYPTOGRAPHY_SPECS_VERSION ?= v0.1.0
CRYPTOGRAPHY_SPECS_URL ?= https://github.com/ethereum/cryptography-specs/releases/download/$(CRYPTOGRAPHY_SPECS_VERSION)/tests.zip
CRYPTOGRAPHY_SPECS_STAMP=cryptography-specs/.version-$(CRYPTOGRAPHY_SPECS_VERSION)

cryptography-specs: $(CRYPTOGRAPHY_SPECS_STAMP) ## ⬇️ Download the BLS and KZG test vectors

$(CRYPTOGRAPHY_SPECS_STAMP):
	@command -v unzip >/dev/null || { echo "unzip is required to extract the BLS/KZG vectors"; exit 1; }
	@rm -rf cryptography-specs
	@mkdir -p cryptography-specs
	@tmpdir=$$(mktemp -d); trap 'rm -rf "$$tmpdir"' EXIT; \
	echo "Downloading BLS/KZG test vectors ($(CRYPTOGRAPHY_SPECS_VERSION))"; \
	curl -L -f -o "$$tmpdir/tests.zip" "$(CRYPTOGRAPHY_SPECS_URL)" || exit 1; \
	unzip -q "$$tmpdir/tests.zip" -d cryptography-specs || exit 1
	@touch $@

# EIP-3076 slashing-protection interchange test vectors, for the validator
# client's `slashing_protection` module (crates/validator/tests/
# interchange_vectors.rs). Pinned, and stamped by version like the fixture trees
# above, so a bump re-downloads rather than passing against the old cases. The
# release ships no asset for this tag, so the tag's source archive is fetched
# and checked against a pinned SHA-256 instead.
SLASHING_PROTECTION_TESTS_VERSION ?= v5.3.0
SLASHING_PROTECTION_TESTS_SHA256 ?= 516d551cfb3e50e4ac2f42db0992f4ceb573a7cb1616d727a725c8161485329f
SLASHING_PROTECTION_TESTS_URL ?= https://github.com/eth-clients/slashing-protection-interchange-tests/archive/refs/tags/$(SLASHING_PROTECTION_TESTS_VERSION).tar.gz
SLASHING_PROTECTION_TESTS_STAMP=slashing-protection-interchange-tests/.version-$(SLASHING_PROTECTION_TESTS_VERSION)

slashing-protection-interchange-tests: $(SLASHING_PROTECTION_TESTS_STAMP) ## ⬇️ Download the EIP-3076 interchange test vectors

$(SLASHING_PROTECTION_TESTS_STAMP):
	@rm -rf slashing-protection-interchange-tests
	@mkdir -p slashing-protection-interchange-tests
	@tmpdir=$$(mktemp -d); trap 'rm -rf "$$tmpdir"' EXIT; \
	echo "Downloading EIP-3076 interchange test vectors ($(SLASHING_PROTECTION_TESTS_VERSION))"; \
	curl -L -f -o "$$tmpdir/tests.tar.gz" "$(SLASHING_PROTECTION_TESTS_URL)" || exit 1; \
	actual=$$(sha256sum "$$tmpdir/tests.tar.gz" | awk '{print $$1}'); \
	if [ "$$actual" != "$(SLASHING_PROTECTION_TESTS_SHA256)" ]; then \
		echo "SHA256 mismatch: expected $(SLASHING_PROTECTION_TESTS_SHA256), got $$actual" >&2; \
		exit 1; \
	fi; \
	tar -xzf "$$tmpdir/tests.tar.gz" -C slashing-protection-interchange-tests --strip-components=1 || exit 1
	@touch $@

# lambdaclass fork of lean-quickstart: genesis keys come from `ethlambda keygen`, and the
# partner clients run their devnet-5 images. An existing lean-quickstart/ is never
# re-cloned, so delete it to pick up a new pin.
LEAN_QUICKSTART_REPO ?= https://github.com/lambdaclass/lean-quickstart.git
LEAN_QUICKSTART_BRANCH ?= devnet5-ethlambda-keygen

lean-quickstart:
	git clone $(LEAN_QUICKSTART_REPO) --branch $(LEAN_QUICKSTART_BRANCH) --depth 1 --single-branch

run-devnet: docker-build lean-quickstart ## 🚀 Run a local devnet using lean-quickstart
	@# The branch name check works offline. On the right branch, also compare against the
	@# remote tip, so a clone left behind by a moved pin is caught too. ls-remote reads the
	@# ref without touching the clone
	@if [ "$$(git -C lean-quickstart rev-parse --abbrev-ref HEAD)" != "$(LEAN_QUICKSTART_BRANCH)" ]; then \
		echo "⚠️  lean-quickstart/ is not on the pinned $(LEAN_QUICKSTART_BRANCH) branch; delete it to re-clone"; \
	else \
		have=$$(git -C lean-quickstart rev-parse HEAD); \
		want=$$(git ls-remote $(LEAN_QUICKSTART_REPO) refs/heads/$(LEAN_QUICKSTART_BRANCH) 2>/dev/null | cut -f1); \
		if [ -z "$$want" ]; then \
			echo "⚠️  could not resolve $(LEAN_QUICKSTART_BRANCH) at $(LEAN_QUICKSTART_REPO); skipping the lean-quickstart/ freshness check"; \
		elif [ "$$have" != "$$want" ]; then \
			echo "⚠️  lean-quickstart/ is at $$(printf '%.8s' "$$have"), but $(LEAN_QUICKSTART_BRANCH) is at $$(printf '%.8s' "$$want"); delete it to re-clone"; \
		fi; \
	fi
	@# Remove local devnet data folder to avoid stale data
	@# NOTE: --cleanData flag in spin-node.sh doesn't work
	@rm -rf lean-quickstart/local-devnet/data/
	@echo "Starting local devnet with ethlambda client (\"$(DOCKER_TAG)\" tag). Logs will be dumped in devnet.log, and metrics served in http://localhost:3000"
	@echo
	@echo "Devnet will be using the current configuration. For custom configurations, modify lean-quickstart/local-devnet/genesis/validator-config.yaml and restart the devnet."
	@echo
	@# Use temp file instead of sed -i for macOS/GNU portability. The tag stops at a `}` so an
	@# image written as a shell parameter default keeps its closing brace
	@sed 's|ghcr.io/lambdaclass/ethlambda:[^ }]*|ghcr.io/lambdaclass/ethlambda:$(DOCKER_TAG)|' lean-quickstart/client-cmds/ethlambda-cmd.sh > lean-quickstart/client-cmds/ethlambda-cmd.sh.tmp \
		&& mv lean-quickstart/client-cmds/ethlambda-cmd.sh.tmp lean-quickstart/client-cmds/ethlambda-cmd.sh
	@echo "Starting local devnet. Press Ctrl+C to stop all nodes."
	@# Generate the genesis keys with the image under test, so they match its leanVM revision
	@cd lean-quickstart \
		&& NETWORK_DIR=local-devnet KEYGEN_IMAGE=ghcr.io/lambdaclass/ethlambda:$(DOCKER_TAG) \
			./spin-node.sh --node all --generateGenesis --metrics > ../devnet.log 2>&1

docs-deps: ## 📦 Install dependencies for generating the documentation
	cargo install --version 0.5.2 --locked mdbook
	cargo install --version 0.12.0 --locked mdbook-linkcheck2

docs: ## 📚 Generate the documentation site under ./book
	mdbook build

docs-serve: ## 📖 Serve the documentation locally with live reload
	mdbook serve --open
