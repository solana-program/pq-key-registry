#!/usr/bin/env bash
# Fails if the locked dependency tree of the offline binary holds a network or
# RPC crate, on any target. `cargo install --locked` builds that same tree.
#   scripts/check-offline-deps.sh [PACKAGE]   (default: solana-pq-keys)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
PACKAGE="${1:-solana-pq-keys}"

# Async runtimes, sockets, HTTP, TLS, QUIC, WebSocket, DNS and browser APIs,
# then the Solana crates that talk to a cluster. Each name also covers the
# crates that it prefixes: `hyper` covers `hyper-rustls`.
GENERIC='tokio|async-std|async-io|smol|mio|socket2|hyper|h2|h3|http|httparse|reqwest|ureq|curl|isahc|surf|attohttpc|rustls|native-tls|openssl|quinn|tungstenite|tonic|tower|jsonrpc|jsonrpsee|hickory|trust-dns|web-sys'
SOLANA='solana-([a-z0-9-]+-)?(rpc|client|quic|tpu|pubsub|net|connection|streamer|gossip|udp|tls)'
DENIED="^((${GENERIC})|(${SOLANA}))(-[a-z0-9-]+)?\$"

crates=$(cargo tree --locked -p "$PACKAGE" -e no-dev --target all --prefix none | sed 's/ .*//' | sort -u)
if found=$(grep -E "$DENIED" <<<"$crates"); then
    echo "$PACKAGE depends on network crates:" >&2
    echo "$found" >&2
    exit 1
fi
echo "$PACKAGE: no network crate among $(wc -l <<<"$crates" | tr -d ' ') dependencies"
