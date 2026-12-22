#!/usr/bin/env bash
# Fails if the locked dependency tree of the offline binary, on any target, is
# not exactly the reviewed crates of scripts/offline-deps.txt, none of which
# is a network or RPC crate. `cargo install --locked` builds that same tree.
#   scripts/check-offline-deps.sh [--write]
# When a crate is added, review it for network code (sockets, HTTP, TLS, RPC),
# then run with --write to record the new tree.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
PACKAGE=solana-pq-keys
REVIEWED=scripts/offline-deps.txt

crates=$(cargo tree --locked -p "$PACKAGE" -e no-dev --target all --prefix none | sed 's/ .*//' | LC_ALL=C sort -u)
if [[ "${1:-}" == --write ]]; then
    echo "$crates" >"$REVIEWED"
elif ! diff -u "$REVIEWED" - <<<"$crates" >&2; then
    echo "The dependency tree of $PACKAGE is not the reviewed one of $REVIEWED." >&2
    echo "Review each added crate for network code, then run: $0 --write" >&2
    exit 1
fi
echo "$PACKAGE: $(wc -l <<<"$crates" | tr -d ' ') dependencies, all reviewed"
