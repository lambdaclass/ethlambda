#!/usr/bin/env bash
# Checks that the release workflows still build and promote images the way
# pr_release_promotion_smoke.yaml reproduces them, so the smoke test cannot keep
# passing after the workflows it stands for have moved away from it:
#
#   - release_promote.yaml checks out the repository's Dockerfile.promote and
#     builds it, handing it the candidate as SOURCE_IMAGE, rather than writing
#     a Dockerfile of its own;
#   - release.yaml derives a candidate's channel from its tag (`rc.N`) and
#     bakes it in through GIT_BRANCH, and neither it nor the Dockerfile sets
#     ETHLAMBDA_CHANNEL, which would replace the baked channel before
#     promotion does.
#
# Comment lines are dropped first, so a comment can neither satisfy a check nor
# fail one.
#
# Usage: check_release_promotion_wiring.sh [repository root, default .]
set -euo pipefail

root="${1:-.}"
failed=0

fail() {
  echo "::error::$1"
  failed=1
}

for file in .github/workflows/release_promote.yaml .github/workflows/release.yaml Dockerfile; do
  if [ ! -f "$root/$file" ]; then
    echo "::error::$file not found under $root"
    exit 1
  fi
done

# The lines of a file that are not `#` comments (YAML, shell and Dockerfile
# alike).
code() {
  grep -v '^[[:space:]]*#' "$root/$1" || true
}

promote=$(code .github/workflows/release_promote.yaml)
release=$(code .github/workflows/release.yaml)
dockerfile=$(code Dockerfile)

# An extended regex matching $1 as one whole word: bare, or inside matching
# quotes. Whatever follows it is for the caller to bound.
word() {
  printf '(%s|"%s"|%s)' "$1" "$1" "'$1'"
}

# The `$...` and `${{ ... }}` below are the literal text expected in the
# workflows, not expansions.
# shellcheck disable=SC2016
{
  promote_build_arg='--build-arg SOURCE_IMAGE="$IMAGE:$RC_TAG$SUFFIX"'
  candidate_channel='GIT_BRANCH=${{ needs.meta.outputs.channel }}'
  # Every `channel=` assignment in release.yaml, in order: a candidate's (the
  # tag after its first `-`, so `rc.1` for v0.2.0-rc.1), then a main push's.
  channel_assignments='channel="${tag#*-}"
channel="$REF_NAME"'
}

sparse_checkout='^[[:space:]]*sparse-checkout:[[:space:]]+'$(word '/Dockerfile\.promote')'([[:space:]]|$)'
build_file='(^|[[:space:]])-f[[:space:]]+'$(word 'Dockerfile\.promote')'([[:space:]]|$)'
# A redirect whose target word ends in Dockerfile.promote (quoted or not, with
# or without a directory), or a tee naming it.
writes_promote='(>[[:space:]]*[^[:space:]|;&]*|tee[[:space:]].*)Dockerfile\.promote'

if ! grep -qE -- "$sparse_checkout" <<< "$promote"; then
  fail "release_promote.yaml does not check out Dockerfile.promote"
fi
if ! grep -qE -- "$build_file" <<< "$promote"; then
  fail "release_promote.yaml does not build with '-f Dockerfile.promote'"
fi
if ! grep -qF -- "$promote_build_arg" <<< "$promote"; then
  fail "release_promote.yaml does not pass the candidate as '$promote_build_arg'"
fi
if grep -qE -- "$writes_promote" <<< "$promote"; then
  fail "release_promote.yaml writes Dockerfile.promote itself instead of building the repository's"
fi

# Trailing comments go too; the `#` inside `${tag#*-}` has no space before it.
found_channels=$(grep -E '^[[:space:]]*channel=' <<< "$release" \
  | sed -E 's/^[[:space:]]+//; s/[[:space:]]+#.*$//' || true)
if [ "$found_channels" != "$channel_assignments" ]; then
  fail "release.yaml does not set the channel as expected: want, in order, ${channel_assignments//$'\n'/, }; found ${found_channels//$'\n'/, }"
fi
if ! grep -qF -- "$candidate_channel" <<< "$release"; then
  fail "release.yaml does not build its candidates with '$candidate_channel'"
fi
if grep -q -- 'ETHLAMBDA_CHANNEL' <<< "$release"; then
  fail "release.yaml sets ETHLAMBDA_CHANNEL: only promotion may"
fi
if grep -q -- 'ETHLAMBDA_CHANNEL' <<< "$dockerfile"; then
  fail "the Dockerfile sets ETHLAMBDA_CHANNEL: only promotion may"
fi

if [ "$failed" -ne 0 ]; then
  exit 1
fi
echo "OK: release.yaml and release_promote.yaml build and promote the way the smoke test does."
