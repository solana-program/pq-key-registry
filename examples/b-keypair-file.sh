#!/usr/bin/env bash
# Use case B: you have no PQ keys, and no seed to use (or would rather not
# use your wallet's).
#
#   examples/b-keypair-file.sh
#
# A keypair file made for this purpose is the wallet. The tool derives the
# PQ keys from it and keeps a key file of the public keys. The keypair file
# is the only secret: keep it, and the key file, where only you can read
# them. The update lock comes from a passphrase rather than the file.
#
# DEMO ONLY: the passphrase is a plain file; use seven random words instead.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

step "Make a keypair file for the registry and fund it"
new_keypair registry-wallet.json
fund registry-wallet.json
demo_passphrase passphrase.txt

step "Register the default key set, derived from the keypair file"
run "$CLI" register --keypair registry-wallet.json "${NET[@]}" \
    --lock-passphrase passphrase.txt --key-file keys.json

step "The registered root matches the key file (no secret needed)"
run "$CLI" status "${NET[@]}" --key-file keys.json

step "Close the registry with the passphrase and get the deposit back"
run "$CLI" close --keypair registry-wallet.json "${NET[@]}" --lock-passphrase passphrase.txt
run "$CLI" status "${NET[@]}" --wallet "$(solana-keygen pubkey registry-wallet.json)"
