# Usage guide

How to register, update and close a wallet's PQ keys with
`solana-pq-key-registry` and `solana-pq-keygen`. See the
[README](../README.md) for an overview and [CLI.md](CLI.md) for every option.

Pick the setup that matches what you have, recipes A, B and C below. Each has
a script in [`examples/`](../examples) that runs it on a local validator
([`a-imported-keys.sh`](../examples/a-imported-keys.sh),
[`b-keypair-file.sh`](../examples/b-keypair-file.sh),
[`c-mnemonic.sh`](../examples/c-mnemonic.sh)); see the
[Quickstart](../README.md#quickstart).

All three recipes assume the program is deployed at `<PROGRAM_ID>` (until a
real ID is set, `--program-id` is required) and use devnet; replace
`-u devnet` for another cluster.

```sh
NET="-u devnet --program-id <PROGRAM_ID>"
```

The scripts of `examples/` run close variants of these recipes: they read
secrets from files instead of prompting, use a fee payer, and also close the
registry. Every recipe writes a key file. Back it up with the wallet backup: it lists
the key set and every public key, and `status --key-file` checks it against
the chain at any time.

## A. You already have PQ keys, and the tool cannot read your wallet seed

For PQ keys generated elsewhere (for example in an HSM) and a wallet that is
only an address to this tool (hardware wallet, remote signer, MPC). The keys are
imported and the update lock comes from a passphrase, so the tool holds no
secret of yours. Needs, per key, the base64 public key in a file and the key
holder's base64 signature of the
[self-check message](PROTOCOL.md#self-check) in another file.

```sh
WALLET=<your wallet address>
# Step 1: build and sign what can be signed here, send nothing. Prints
# BLOCKHASH, the message to sign and the NONCE of the new lock.
solana-pq-key-registry register --wallet-address $WALLET $NET \
    --keys 0x0101=1 --import-key 0x0101:0:mldsa44.pk:mldsa44.sig \
    --lock-passphrase ASK --key-file keys.json --sign-only
# Step 2: sign the printed message with the wallet (base58 signature) ...
# Step 3: within 30 seconds, the same command with the printed values.
solana-pq-key-registry register --wallet-address $WALLET $NET \
    --keys 0x0101=1 --import-key 0x0101:0:mldsa44.pk:mldsa44.sig \
    --lock-passphrase ASK --key-file keys.json \
    --blockhash <BLOCKHASH> --lock-nonce <NONCE> --signer $WALLET=<SIGNATURE>
```

`--fee-payer <file>` pays the fees if the wallet holds no SOL. Choose the
passphrase with real entropy and keep it: with the on-chain nonce it is all
that opens the lock for `update` and `close` (see
[Wallets without a readable seed](#wallets-without-a-readable-seed)).
Add more keys with more `--keys` and `--import-key` entries.

## B. You have no PQ keys and no way to read a wallet seed, or would rather not use it

Use a keypair file made for this purpose. The tool derives the PQ keys and the
update lock from it, and nothing leaves your machine, but the file is the
only secret: whoever has it controls the registration, and if you lose it
you lose the keys. Keep it, like the key file, where only you can read it,
and back both up.

```sh
solana-keygen new --outfile registry-wallet.json   # the address is the wallet
solana-pq-key-registry register --keypair registry-wallet.json $NET --key-file keys.json
solana-pq-key-registry status $NET --key-file keys.json
```

To lock updates with a passphrase instead of the file, add
`--lock-passphrase ASK` to `register`, and to `update` and `close`. (The tool
does not encrypt the keypair file itself: use an encrypted disk or
a secret store for it.)

## C. Your wallet's seed is at hand (a mnemonic you hold, a hardware wallet's recovery phrase)

Everything derives from the wallet, so the wallet backup is the only backup.
The mnemonic never goes on the command line, where it would leak into the
shell history and the process list. `--mnemonic ASK` asks for it on the
terminal; `--mnemonic FILE` reads the words from a file that only you can read
(`chmod 600`; the words may span lines). Put the file on an encrypted disk or
in a secret store, and delete it when done.

```sh
solana-pq-key-registry register --mnemonic ASK $NET --key-file keys.json
solana-pq-key-registry status   $NET --key-file keys.json
solana-pq-key-registry update   --mnemonic ASK $NET --keys 0x0101=2,0x0201=2 --key-file keys-2.json
solana-pq-key-registry close    --mnemonic ASK $NET
# or, without prompts:
solana-pq-key-registry register --mnemonic ./wallet.mnemonic $NET --key-file keys.json
```

If the wallet has a BIP39 passphrase (the "25th word"), add
`--bip39-passphrase ASK|FILE` (the first line of the file). Add
`--account-index N` for another account of the same mnemonic. The
wallet's secrets stay with the wallet, so a hardware wallet needs nothing
more than its recovery phrase here.

## Storing the secret keys

By default the tool stores no secret: every PQ key is derived from the wallet
seed when needed. To keep the secrets of the derived keys on their own, for
example to hand one to a signer that must not see the wallet seed, add
`--secret-dir DIR` to `solana-pq-keygen root` or `self-check`, or to
`solana-pq-key-registry register` or `update`. It writes
one base64 file per derived key, `SCHEME-INDEX.seed`, to `DIR` (created
owner-only; it must not exist yet). `--secret-format` picks what is in it:

- `seed` (the default): the 32 to 96 bytes (by scheme) that the scheme's deterministic key
  generation takes, the output of the HKDF step in
  [docs/PROTOCOL.md](PROTOCOL.md). It is small, and it regenerates both
  the secret key and the public key with any backend that passes the
  known-answer tests.
- `secret-key`: the expanded secret key, ready to sign with (`SCHEME-INDEX.sk`).
  Larger (1281 bytes, about 1.7 KB in base64, for FN-DSA-R3-512), but it needs
  no key generation. For ML-DSA the secret key is the 32-byte seed itself, so
  `secret-key` and `seed` files hold the same bytes.

```sh
solana-pq-keygen root --mnemonic ASK --secret-dir ./pq-secrets --secret-format seed
```

Each file is a secret: whoever reads it can sign with that key, so keep the
directory as private as the wallet backup. A file holds one key only, not the
wallet seed. Imported keys are skipped, as this tool never held them. With
`register` and `update`, the files are written once the transaction is
confirmed, like the key file.

## Which wallet signs

The PQ keys are derived from the ed25519 seed of the wallet that signs, so
every address has its own tree.

- With `--mnemonic ASK|FILE`, the wallet is derived at `m/44'/501'/<account-index>'/0'`
  (default index 0), the path most Solana wallets, such as Phantom, use.
- With `--keypair <file>`, the wallet is that keypair. Use this for wallets
  without a derivation path, such as those from `solana-keygen new`.
- `--fee-payer <file>` pays the fees and the deposit, so the wallet itself
  needs no SOL.

`update` and `close` reveal the secret of the current update lock. If such a
transaction does not land, run `update` again (the same keys are fine) until
a new lock is confirmed.

## Wallets without a readable seed

A hardware wallet, a remote signer or a threshold (MPC) key does not give out
its ed25519 seed, so the tool cannot derive PQ keys from it. Such a wallet is
given by `--wallet-address` instead, and then:

- **Every key is imported**: generated elsewhere, for example in an HSM.
  `--import-key SCHEME_ID:KEY_INDEX:PUBLIC_KEY_FILE:SIGNATURE_FILE` (repeat
  it per key) takes the base64 public key and the key holder's signature of
  the self-check message, which the tool verifies. Imported keys can also be
  mixed with derived ones when the seed is readable. The wallet backup does
  not cover an imported key, so keep the key file
  ([Imported keys](PROTOCOL.md#imported-keys)).
- **The update lock comes from a passphrase**, like an ssh key's. (A wallet
  whose seed the tool can read may use one too, instead of the seed; the
  passphrase then replaces the seed as the lock source for good, and later
  updates keep it. Only `update --new-lock-passphrase` changes it, and no
  option moves a lock back to the seed.)
  `--lock-passphrase ASK` asks for it on the terminal (twice when it is
  set), and `--lock-passphrase FILE` reads the first line of a file that
  only you can read (write `./ASK` for a file named `ASK`).
  Nothing is stored locally: the passphrase and the nonce on chain are
  enough to open the lock. The lock is public, so the passphrase must have
  real entropy (about 80 bits, such as seven random words); see
  [Passphrase lock](PROTOCOL.md#passphrase-lock). `update
  --new-lock-passphrase ASK|FILE` changes it, and also moves a seed-derived lock to a
  passphrase. A lock is never taken as given, so there is no way to register
  one derived elsewhere.
- **The wallet signs elsewhere**, with the two-step flow of the Solana CLI.
  Run `register`, `update` or `close` with `--sign-only`: it signs what it can,
  sends nothing, and prints the blockhash, the message to sign and, for
  `register` and `update`, the nonce of the new lock (one `label: value` line each,
  for scripts). Sign the message with
  the wallet, then within 30 seconds (the blockhash expires after 150 slots, about 30
  seconds at 200 ms per slot)
  run the same command again, without `--sign-only` and with `--blockhash`,
  `--lock-nonce` (`register` and `update` only) and
  `--signer ADDRESS=SIGNATURE` (the signature in base58),
  which rebuilds the same transaction and sends it. No key file is written
  until the transaction is confirmed.
  The 30 seconds include the second run's passphrase prompt (twice, for a
  new lock) and the wallet's confirmation, so use a passphrase file there,
  or be ready. `--lock-nonce` is only for the nonce that the `--sign-only`
  run just printed: never pass one that an earlier transaction used, because
  the unlock of every used nonce is public and a lock built on it is open.
  The tool refuses only the current one.

[`examples/a-imported-keys.sh`](../examples/a-imported-keys.sh) runs recipe A on a
local validator, with the `holder_key` and `wallet_sign` examples standing in
for the key holder and the wallet. They are not part of the released tool.

## Key sets and key files

- `--keys` picks which keys to commit, as `scheme_id=count` in hex, e.g.
  `--keys 0x0101=2,0x0201=2`. `solana-pq-keygen schemes` lists the
  IDs. The default is `0x0101=1,0x0201=1,0x0301=1`. A non-default key set is
  needed to rebuild the root, so back it up.
- `--key-file <path>` writes the wallet address, the key set, the root and
  every committed public key (no secrets). It is what a wallet needs after
  Q-day besides its seed. It lists every public key, so keep it private: the
  keys are safest hidden until a spend needs one. `solana-pq-keygen check-key-file` and
  `solana-pq-key-registry status --key-file` rebuild the root from it. The CLI never overwrites an
  existing file.

There is no way to register a root computed elsewhere: `register` and
`update` always derive or verify and self-check the keys themselves.
