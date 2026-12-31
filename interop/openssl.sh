#!/usr/bin/env bash
# Signature-only cross-check of dual bundles. The caller must separately check the manifest.
set -euo pipefail
if [[ $# != 2 ]]; then echo 'Usage: openssl.sh BUNDLE TRUST' >&2; exit 2; fi
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
[[ $(wc -l < "$1") -eq 11 && $(wc -l < "$2") -eq 6 ]]
[[ $(sed -n '6p' "$1") == dual ]]
head -n 9 "$1" > "$dir/message"
for i in 0 1; do
  sed -n "$((5+i))p" "$2" | tr -d "\n" | openssl base64 -A -d > "$dir/pub"
  sed -n "$((10+i))p" "$1" | tr -d "\n" | openssl base64 -A -d > "$dir/signature"
  openssl pkeyutl -verify -pubin -keyform DER -inkey "$dir/pub" -rawin -in "$dir/message" -sigfile "$dir/signature"
done
