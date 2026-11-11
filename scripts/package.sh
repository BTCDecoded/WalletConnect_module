#!/usr/bin/env bash
# Lay out a local module source from a built release binary. Builds nothing.
#   scripts/package.sh <out-dir> [binary]      (binary defaults to $GATEWAY_BIN)
# Result:
#   <out>/index.json
#   <out>/blvm-wallet-gateway/v<version>/blvm-wallet-gateway-<arch>-linux
#   <out>/blvm-wallet-gateway/v<version>/sha256sums.txt
set -euo pipefail

out="${1:?usage: package.sh <out-dir> [binary]}"
bin="${2:-${GATEWAY_BIN:-}}"
[ -n "$bin" ] && [ -f "$bin" ] || { echo "binary not found: set GATEWAY_BIN or pass its path" >&2; exit 1; }

version="$(sed -n 's/^version = "\(.*\)"/\1/p' "$(dirname "$0")/../Cargo.toml" | head -n1)"
arch="$(uname -m)"
name="blvm-wallet-gateway-${arch}-linux"
dir="$out/blvm-wallet-gateway/v${version}"

mkdir -p "$dir"
cp "$bin" "$dir/$name"
chmod 755 "$dir/$name"
(cd "$dir" && sha256sum "$name" > sha256sums.txt)
printf '{"blvm-wallet-gateway": {"version": "%s"}}\n' "$version" > "$out/index.json"
echo "packaged $dir/$name"
