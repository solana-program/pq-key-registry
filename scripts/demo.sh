#!/usr/bin/env bash
# End-to-end demo on a local validator: register a PQ key root for a wallet,
# check it, rotate it to a new key set, and close the registry.
#
#   scripts/demo.sh
#
# It walks one wallet through the whole lifecycle of its registry account,
# the PDA [b"registry", wallet] that maps the wallet address to a 32-byte
# Merkle root over its PQ public keys:
#
#   (no account) ──register──▶ Registered(root v1) ──update──▶ Registered(root v2)
#        ▲                                                            │
#        └──────────────────────────close─────────────────────────────┘
#
#   register  Create: creates the PDA, stores root v1 and an update lock,
#             takes the deposit.
#   status    reads the PDA; anyone can check it, no secret needed.
#   update    Update: opens the lock, overwrites the root and sets a new lock
#             (same PDA, same deposit).
#   close     Close:  opens the lock, deletes the PDA and refunds the deposit.
#
# A last section registers a second wallet, whose seed the tool never reads,
# with imported keys, a passphrase lock and a separately signed transaction.
#
# Every state change is a transaction signed by the wallet's ed25519 key;
# the program refuses it otherwise. Update and Close also reveal the lock's
# secret, which only the wallet seed can derive. The keys themselves never go
# on chain: only the root does, and the key files written below hold the
# public keys.
#
# Needs the Solana CLI 4.4 or later (`solana`, `solana-keygen`,
# `solana-test-validator`, `cargo build-sbf`) on PATH. Env:
#   RPC_PORT   validator RPC port (default 8899)
#   KEEP=1     leave the validator running after the demo
#
# DEMO ONLY: the mnemonic below is a public BIP39 test vector, written to a
# private file for `--mnemonic`. For a real wallet use `--mnemonic ASK`.

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RPC_PORT="${RPC_PORT:-8899}"
URL="http://127.0.0.1:${RPC_PORT}"
MNEMONIC="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

PROGRAM_SO="$REPO/target/deploy/solana_pq_key_registry_program.so"
PROGRAM_KEYPAIR="$REPO/target/deploy/solana_pq_key_registry_program-keypair.json"
CLI="$REPO/target/release/solana-pq-key-registry"
KEYGEN="$REPO/target/release/solana-pq-keygen"
EXAMPLES="$REPO/target/release/examples"
TMP_ROOT="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "${TMP_ROOT%/}/pq-key-registry-demo.XXXXXX")"
VALIDATOR_PID=""

step() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
run() { printf '$ %s\n' "$*" | sed "s|$CLI|solana-pq-key-registry|"; "$@"; }

cleanup() {
    if [[ -n "$VALIDATOR_PID" && -z "${KEEP:-}" ]]; then
        kill "$VALIDATOR_PID" 2>/dev/null || true
        wait "$VALIDATOR_PID" 2>/dev/null || true
    fi
    echo
    echo "work dir (key files, validator log): $WORK"
}
trap cleanup EXIT

for tool in solana solana-keygen solana-test-validator cargo-build-sbf; do
    command -v "$tool" >/dev/null || { echo "error: $tool not found on PATH" >&2; exit 1; }
done
if solana -u "$URL" cluster-version >/dev/null 2>&1; then
    echo "error: something is already serving RPC on port $RPC_PORT; stop it or set RPC_PORT" >&2
    exit 1
fi

step "Build the program and the CLI"
run cargo build-sbf --manifest-path "$REPO/program/Cargo.toml"
# The examples are the stand-ins for an HSM and a hardware wallet, used at the end.
run cargo build --release --manifest-path "$REPO/Cargo.toml" -p solana-pq-key-registry -p solana-pq-keygen --bins --examples
PROGRAM_ID="$(solana-keygen pubkey "$PROGRAM_KEYPAIR")"
echo "program ID: $PROGRAM_ID"

step "Start a local validator with the registry program"
solana-test-validator --reset --quiet \
    --ledger "$WORK/ledger" --rpc-port "$RPC_PORT" \
    --bpf-program "$PROGRAM_ID" "$PROGRAM_SO" \
    >"$WORK/validator.log" 2>&1 &
VALIDATOR_PID=$!
for _ in $(seq 1 60); do
    solana -u "$URL" cluster-version >/dev/null 2>&1 && break
    kill -0 "$VALIDATOR_PID" 2>/dev/null || { echo "error: validator exited, see $WORK/validator.log" >&2; exit 1; }
    sleep 1
done
solana -u "$URL" cluster-version >/dev/null || { echo "error: validator did not start" >&2; exit 1; }
echo "validator up at $URL"

# Everything below runs in the work dir, so file names stay short.
cd "$WORK"

# The wallet (derived from the mnemonic at m/44'/501'/0'/0') only signs. A
# separate fee payer pays fees and the rent deposit, so the wallet needs no
# SOL. The wallet has no registry yet: its PDA does not exist.
step "Fund a fee payer"
solana-keygen new --no-bip39-passphrase --silent --force -o payer.json >/dev/null
run solana -u "$URL" airdrop 2 "$(solana-keygen pubkey payer.json)"

NET=(-u "$URL" --program-id "$PROGRAM_ID")
umask 077
printf '%s\n' "$MNEMONIC" > mnemonic.txt
SIGN=(--mnemonic mnemonic.txt --fee-payer payer.json)

# ── Lifecycle 1/3: Create ────────────────────────────────────────────────
# Off-chain, the CLI derives the default key set (ML-DSA-44, FN-DSA-R3-512,
# SLH-DSA-SHA2-128s) from the wallet's seed, signs and verifies a test
# message with every key, and builds the root. Only if that self-check passes
# does it send, in one transaction, a transfer of the deposit to the PDA
# (from the fee payer: ~0.0017 SOL, refundable) and `Create { root, lock }`,
# signed by the wallet. The program creates the 114-byte PDA and stores
# { wallet, root, lock } in it. Registering again would fail: one PDA per
# wallet.
step "[Create] Register: self-check the default key set, then create the registry with its root"
run "$CLI" register --verbose "${SIGN[@]}" "${NET[@]}" --key-file keys-v1.json | tee register.out
WALLET="$(awk '/^wallet:/ {print $2}' register.out)"

# Anyone can read the PDA. Comparing it with the key file (public keys, no
# secrets) confirms the chain holds the root of those keys.
step "[Registered] Status: the registered root matches the key file (no secret needed)"
run "$CLI" status --wallet "$WALLET" "${NET[@]}" --key-file keys-v1.json

# ── Lifecycle 2/3: Update ────────────────────────────────────────────────
# A different key set gives a different root. `Update`, signed by the same
# wallet, reveals the unlock of the current lock, overwrites the root and
# sets a new lock in the existing PDA: same address, same deposit. The old
# root is gone, so keys-v1.json no longer matches.
step "[Update] Rotate to two keys each of ML-DSA-44 and FN-DSA-R3-512"
run "$CLI" update "${SIGN[@]}" "${NET[@]}" --keys 0x0101=2,0x0201=2 --key-file keys-v2.json
# The key file names its wallet, so --wallet is not needed.
run "$CLI" status "${NET[@]}" --key-file keys-v2.json
run "$KEYGEN" check-key-file keys-v2.json

# ── Lifecycle 3/3: Close ─────────────────────────────────────────────────
# `Close`, signed by the wallet and revealing the current unlock, deletes
# the PDA and sends its deposit to the wallet: `close` refunds the wallet by
# default, even though the fee payer paid the deposit (`--destination`
# picks another account). The wallet is back where it started: no
# registered root, so it could `register` again from scratch.
step "[Close] Delete the registry and refund the deposit to the wallet"
run "$CLI" close "${SIGN[@]}" "${NET[@]}"
# Expect "(not registered)".
run "$CLI" status --wallet "$WALLET" "${NET[@]}"

# ── A wallet whose seed the tool never reads ────────────────────────────
# A hardware wallet, a remote signer or an MPC key gives out only its address
# and signatures. The tool is then given `--wallet-address`, and:
#   - every key is imported: made elsewhere (here `holder_key` stands in
#     for an HSM), with the holder's signature of the self-check message,
#     which the tool verifies;
#   - the update lock comes from a passphrase, like an ssh key's, not from the
#     wallet seed;
#   - the wallet signs in a separate step (here `wallet_sign` stands in
#     for the device): `register --sign-only` prints the blockhash and the
#     message to sign, and the same command with `--blockhash`, `--lock-nonce`
#     and `--signer ADDRESS=SIGNATURE` rebuilds the transaction and sends it.
# DEMO ONLY: the holder's secret keys and the passphrase are plain files.
step "[Imported keys, passphrase lock] Register a wallet the tool knows only by its address"
solana-keygen new --no-bip39-passphrase --silent --force -o hw-wallet.json >/dev/null
HW="$(solana-keygen pubkey hw-wallet.json)"
run "$EXAMPLES/holder_key" 0x0101 hsm-ml
run "$EXAMPLES/holder_key" 0x0201 hsm-fn
printf '%s\n' "demo only passphrase, use seven random words instead" > passphrase.txt
chmod 600 passphrase.txt
HW_KEYS=(--wallet-address "$HW" --keys 0x0101=1,0x0201=1
    --import-key 0x0101:0:hsm-ml.pk:hsm-ml.sig --import-key 0x0201:0:hsm-fn.pk:hsm-fn.sig)
HW_REGISTER=(register "${HW_KEYS[@]}" --lock-passphrase passphrase.txt --fee-payer payer.json "${NET[@]}")
run "$CLI" "${HW_REGISTER[@]}" --sign-only | tee hw-register.out
BLOCKHASH="$(awk '/^blockhash:/ {print $2}' hw-register.out)"
MESSAGE="$(awk '/^message to sign/ {print $5}' hw-register.out)"
LOCK_NONCE="$(grep -o -- '--lock-nonce [^ `]*' hw-register.out | awk '{print $2}')"

step "[Imported keys, passphrase lock] The wallet signs the message; the same command with --signer sends it"
SIGNATURE="$("$EXAMPLES/wallet_sign" hw-wallet.json "$MESSAGE")"
run "$CLI" "${HW_REGISTER[@]}" --blockhash "$BLOCKHASH" --lock-nonce "$LOCK_NONCE" --signer "$HW=$SIGNATURE"

# Nothing is written until the transaction is confirmed. `root` rebuilds the
# key file from the same keys (an offline command, so in `solana-pq-keygen`), and `status` compares it with the chain.
step "[Imported keys, passphrase lock] Write the key file and check it against the chain"
run "$KEYGEN" root "${HW_KEYS[@]}" --key-file keys-hw.json
run "$CLI" status "${NET[@]}" --key-file keys-hw.json

step "Done"
if [[ -n "${KEEP:-}" ]]; then
    echo "validator still running (pid $VALIDATOR_PID) at $URL"
fi
