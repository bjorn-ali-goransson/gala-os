#!/usr/bin/env bash
# The update feed's signing keys for a Release job (ROADMAP R8; WORKFLOW
# "The update feed"). They live in the private R2 bucket $KEYS_BUCKET as the
# object `feed-keys` (a GALA_FEED_KEYS value), never in the public feed
# bucket. The first publish against an empty feed makes them there; every
# later run reads them. They reach the job's later steps as GALA_FEED_KEYS,
# each seed masked in the log first. A publish also reads the release key
# (the object `release-key`, made by the first publish whose feed records
# none) into GALA_RELEASE_KEY. Whoever controls this repository's Release
# workflow (its `release` environment's R2 credentials) controls these keys.
#
#   feed-keys.sh publish   read the keys, or make them for an empty feed;
#                          the release key too (needs target/feed pulled)
#   feed-keys.sh sign      read the keys (refresh, renew-root)
#
# Needs FEED_URL, FEED_BUCKET, KEYS_BUCKET, AWS_ENDPOINT_URL and the R2
# credentials (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY) in the environment.
set -euo pipefail

mode=${1:?usage: feed-keys.sh publish|sign}
fail() { echo "::error::feed keys: $*"; exit 1; }

# The repository's settings this job needs, named when missing (an empty
# variable shows up as `s3://` or `https://.r2...`, not as an error).
[ "$AWS_ENDPOINT_URL" != "https://.r2.cloudflarestorage.com" ] ||
  fail "the variable R2_ACCOUNT_ID is not set (Settings, Environments, release)"
[ "$FEED_BUCKET" != "s3://" ] ||
  fail "the variable R2_BUCKET is not set (the public feed bucket)"
[ -n "${AWS_ACCESS_KEY_ID:-}" ] && [ -n "${AWS_SECRET_ACCESS_KEY:-}" ] ||
  fail "the secrets R2_ACCESS_KEY_ID and R2_SECRET_ACCESS_KEY are not set"
[ "$FEED_BUCKET" != "$KEYS_BUCKET" ] ||
  fail "KEYS_BUCKET is the public feed bucket: the keys need a private one"

keys=$(mktemp)
err=$(mktemp)
trap 'rm -f "$keys" "$err"' EXIT

if aws s3 cp "$KEYS_BUCKET/feed-keys" "$keys" --only-show-errors 2>"$err"; then
  echo "feed keys: read from $KEYS_BUCKET/feed-keys"
else
  grep -q "(404)" "$err" || { cat "$err" >&2; fail "reading $KEYS_BUCKET/feed-keys failed"; }
  # No keys. Only a publish against an empty feed may make them: a feed
  # with a root was signed by keys that are gone, and new ones would be
  # refused by every client that took that root.
  [ "$mode" = publish ] ||
    fail "$KEYS_BUCKET/feed-keys does not exist; the first publish makes it"
  root=$(curl -sS -o /dev/null -w '%{http_code}' "$FEED_URL/1.root.json")
  case $root in
    404) ;;
    200) fail "$FEED_URL has a root but $KEYS_BUCKET/feed-keys is missing: the keys are lost (put back a copy; a new root 1 needs a new, empty feed bucket)" ;;
    *) fail "$FEED_URL/1.root.json answered HTTP $root: cannot tell whether the feed is empty" ;;
  esac
  # The key ids go to the log (stderr); the seeds only to the file.
  cargo xtask feed keygen > "$keys"
  # Never over keys another run made meanwhile.
  aws s3api put-object --bucket "${KEYS_BUCKET#s3://}" --key feed-keys \
    --body "$keys" --if-none-match '*' > /dev/null ||
    fail "storing new keys in $KEYS_BUCKET/feed-keys failed (made by another run?)"
  echo "feed keys: made for the empty feed and stored in $KEYS_BUCKET/feed-keys"
  echo "New feed keys made and stored in \`$KEYS_BUCKET/feed-keys\` (keep a copy offline)." >> "$GITHUB_STEP_SUMMARY"
fi

# Mask every seed before the value goes anywhere a step could print it.
while read -r role seed; do
  case $role in ''|'#'*) continue ;; esac
  [ -n "${seed:-}" ] || fail "feed-keys: a line for $role has no seed"
  echo "::add-mask::$seed"
done < "$keys"
{
  echo "GALA_FEED_KEYS<<GALA_FEED_KEYS_END"
  cat "$keys"
  echo "GALA_FEED_KEYS_END"
} >> "$GITHUB_ENV"

# The release key (publish only): the key every release's manifest is
# signed with and every kernel trusts (ARCHITECTURE "Chain of trust"). It
# is the object `release-key` beside `feed-keys`, a GALA_RELEASE_KEY
# value. The first publish whose feed records no release key makes it; a
# feed whose latest release records one needs that one (a new key would
# be refused by every kernel released so far). Needs the feed's metadata
# pulled into target/feed.
[ "$mode" = publish ] || exit 0
release=$(mktemp)
trap 'rm -f "$keys" "$err" "$release"' EXIT
recorded=$(cargo xtask feed release-key target/feed)
if aws s3 cp "$KEYS_BUCKET/release-key" "$release" --only-show-errors 2>"$err"; then
  echo "release key: read from $KEYS_BUCKET/release-key (the feed records ${recorded})"
else
  grep -q "(404)" "$err" || { cat "$err" >&2; fail "reading $KEYS_BUCKET/release-key failed"; }
  [ "$recorded" = none ] ||
    fail "$KEYS_BUCKET/release-key is missing but the feed's latest release was signed by release key $recorded: the key is lost (put back a copy; every kernel released so far trusts only it)"
  # The key id goes to the log (stderr); the seed only to the file.
  cargo xtask feed release-keygen > "$release"
  aws s3api put-object --bucket "${KEYS_BUCKET#s3://}" --key release-key \
    --body "$release" --if-none-match '*' > /dev/null ||
    fail "storing a new release key in $KEYS_BUCKET/release-key failed (made by another run?)"
  echo "release key: made (the feed recorded none) and stored in $KEYS_BUCKET/release-key"
  echo "A new release key made and stored in \`$KEYS_BUCKET/release-key\` (keep a copy offline)." >> "$GITHUB_STEP_SUMMARY"
fi
while read -r word seed; do
  case $word in ''|'#'*) continue ;; esac
  [ -n "${seed:-}" ] || fail "release-key: the line has no seed"
  echo "::add-mask::$seed"
done < "$release"
{
  echo "GALA_RELEASE_KEY<<GALA_RELEASE_KEY_END"
  cat "$release"
  echo "GALA_RELEASE_KEY_END"
} >> "$GITHUB_ENV"
