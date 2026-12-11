#!/usr/bin/env bash
# Use case C: the wallet's seed is at hand, for example the recovery phrase
# of a hardware wallet.
#
#   examples/c-mnemonic.sh
#
# Everything derives from the wallet, so the wallet backup is the only
# backup, and the update lock needs no passphrase. It walks the registry
# account through its lifecycle:
#
#   (no account) ──register──▶ Registered(root v1) ──update──▶ Registered(root v2)
#        ▲                                                            │
#        └──────────────────────────close─────────────────────────────┘
#
# `register` self-checks the keys, creates the registry PDA
# [b"registry", wallet] and stores the root and an update lock, taking a
# refundable deposit. `update` and `close` reveal the lock's unlock, which
# only the wallet seed can derive. `status` reads the PDA, so anyone can
# check it with the key file, which holds public keys only.
#
# DEMO ONLY: the mnemonic below is a public BIP39 test vector. The CLI takes
# it as an argument, which leaks it into the shell history and the process
# list: never use a real one (see the README warning).

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

MNEMONIC="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

step "Fund a fee payer, so that the wallet needs no SOL"
new_keypair payer.json
fund payer.json
SIGN=(--mnemonic "$MNEMONIC" --fee-payer payer.json)

step "Register the default key set"
run "$CLI" register "${SIGN[@]}" "${NET[@]}" --key-file keys-v1.json
run "$CLI" status "${NET[@]}" --key-file keys-v1.json

step "Update: rotate to two keys each of ML-DSA-44 and FN-DSA-R3-512"
run "$CLI" update "${SIGN[@]}" "${NET[@]}" --keys 0x0101=2,0x0201=2 --key-file keys-v2.json
run "$CLI" status "${NET[@]}" --key-file keys-v2.json
run "$CLI" check-key-file keys-v2.json

step "Close the registry and get the deposit back"
run "$CLI" close "${SIGN[@]}" "${NET[@]}"
