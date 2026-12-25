#!/usr/bin/env bash
set -euo pipefail

OUT="${1:-nfqws2-android.zip}"

chmod 755 action.sh boot-completed.sh customize.sh post-fs-data.sh service.sh uninstall.sh \
  bin/nfqws2-ctl lib/*.sh lib/ctl/*.sh system/bin/* binaries/*/* 2>/dev/null || true

rm -f "$OUT"
zip -q -r -9 -X "$OUT" \
  module.prop customize.sh post-fs-data.sh service.sh action.sh boot-completed.sh uninstall.sh README.md README_EN.md LICENSE changelog.md \
  META-INF bin binaries blobs defaults lib lists lua strategies strategy-catalogs system webroot \
  -x 'lua/zapret-tests.lua'

unzip -p "$OUT" module.prop | grep -Fx 'id=nfqws2-android'
unzip -l "$OUT" | grep -Eq '[[:space:]]META-INF/com/google/android/update-binary$'
unzip -l "$OUT" | grep -Eq '[[:space:]]post-fs-data\.sh$'
unzip -l "$OUT" | grep -Eq '[[:space:]]boot-completed\.sh$'
unzip -l "$OUT" | grep -Eq '[[:space:]]bin/nfqws2-ctl$'
unzip -l "$OUT" | grep -Eq '[[:space:]]system/bin/nfqws2-ctl$'
unzip -l "$OUT" | grep -Eq '[[:space:]]lib/common\.sh$'
unzip -l "$OUT" | grep -Eq '[[:space:]]lib/ctl/core\.sh$'
unzip -l "$OUT" | grep -Eq '[[:space:]]lib/ctl/xray\.sh$'
for abi in android-arm android-arm64 android-x86 android-x86_64; do
  unzip -l "$OUT" | grep -Eq "[[:space:]]binaries/$abi/nfqws2$"
done
unzip -l "$OUT" | grep -Eq '[[:space:]]bin/pkglist\.jar$'
! unzip -l "$OUT" | grep -Eq '[[:space:]]bin/pkglist\.dex$'
! unzip -l "$OUT" | grep -Eq '[[:space:]]lua/zapret-tests\.lua$'
unzip -l "$OUT" | tail -n 1
