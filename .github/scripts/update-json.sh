#!/usr/bin/env bash
set -euo pipefail

TAG="${1:?usage: update-json.sh <tag> [zip-url]}"
ZIP_URL="${2:-}"
REF="${3:-HEAD}"

if [ -z "${GITHUB_REPOSITORY:-}" ]; then
  echo "::error::GITHUB_REPOSITORY is not set" >&2
  exit 1
fi

ver=$(git show "$REF:module.prop" | sed -n 's/^version=//p' | tr -d '\r')
code=$(git show "$REF:module.prop" | sed -n 's/^versionCode=//p' | tr -d '\r')
[ -n "$ver" ] || ver="$TAG"
case "$code" in
  ''|*[!0-9]*)
    echo "::error::invalid versionCode on $REF: ${code:-<empty>}" >&2
    exit 1
    ;;
esac

if [ -z "$ZIP_URL" ]; then
  ZIP_URL=$(gh api "repos/${GITHUB_REPOSITORY}/releases/tags/$TAG" \
    | jq -r '[.assets[] | select(.name | endswith(".zip")) | (.browser_download_url // .url)][0] // empty' || true)
fi
if [ -z "$ZIP_URL" ]; then
  ZIP_URL="https://github.com/${GITHUB_REPOSITORY}/releases/download/$TAG/nfqws2-android-$TAG.zip"
fi

changelog_url="https://raw.githubusercontent.com/${GITHUB_REPOSITORY}/main/changelog.md"
jq -n \
  --arg v "$ver" \
  --argjson c "$code" \
  --arg z "$ZIP_URL" \
  --arg l "$changelog_url" \
  '{version: $v, versionCode: $c, zipUrl: $z, changelog: $l}' > update.json

jq -e '.version and (.versionCode | type == "number") and .zipUrl and .changelog' update.json >/dev/null
cat update.json
