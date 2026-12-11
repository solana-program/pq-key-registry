# pq-key-registry

Lets a Solana wallet commit, today, to a set of post-quantum (PQ) public keys,
so that if ed25519 is ever broken the wallet can still be controlled with those
keys.

A wallet derives PQ key pairs from its own ed25519 seed, so its existing
backup (mnemonic or keypair file) also covers them, commits to their public
keys in a Merkle root, and registers that root on chain with its ed25519
signature. If ed25519 falls, validators can be patched to accept a PQ
signature from any committed key in place of the wallet's ed25519 signature.
This repository covers the registration side: deriving the keys, building the
root, and the on-chain registry.

> **Status: demo.** The protocol, key derivation, on-chain program and CLI
> are implemented and tested end to end on a local validator. Nothing has
> been audited, and the program has no fixed program ID yet.

> [!WARNING]
> **Experimental cryptography.** The PQ signature implementations come from
> RustCrypto (`ml-dsa`, `slh-dsa`) and `tide-fn-dsa`. They are pre-1.0 or
> pre-release and unaudited. FN-DSA-R3 keygen uses `tide-fn-dsa`'s Rust port
> of the round-3 Falcon reference keygen, checked against every key pair of
> the round-3 KAT files; we plan to replace it with our own Falcon wrapper.

> [!WARNING]
> **Demo only: secrets on the command line.** The CLI takes the mnemonic and
> the BIP39 passphrase as arguments. They end up in
> shell history and are visible to other processes. Do not use it with a
> wallet that holds real funds.

## How it works

```text
 wallet seed ─▶ PQ key pairs ─▶ root (binds wallet + key set) ─▶ registry PDA [b"registry", wallet]
          (off-chain, never leaves the wallet)                 (on chain, signed with ed25519)
```

1. **Off-chain.** The wallet derives PQ key pairs (by default one each of
   ML-DSA-44, FN-DSA-R3-512 and SLH-DSA-SHA2-128s) from its ed25519 seed,
   self-checks that every key works, and commits to their public keys in a
   Merkle root that also binds the wallet address and the key set.
2. **Before Q-day.** The wallet registers the root in its registry account,
   authorized by its ed25519 signature, together with an update lock. It can
   replace the root or close the account at any time, by revealing the
   lock's secret, which only the wallet seed can derive. The account costs a
   refundable deposit of about 0.0017 SOL.
3. **Q-day (not this repository).** The cluster halts and restores registry
   state from a snapshot. A forged ed25519 signature cannot open the update
   lock, so a wallet that registered before the attack keeps its root in
   every later snapshot. Patched validators then stop trusting ed25519 and
   instead accept a PQ signature from any key in the wallet's registered
   root, with its Merkle proof.

The registry program cannot move funds on its own. Every program (System,
Token, Stake, ...) decides authority by whether the wallet *signed*, and only
the runtime decides that. The program just records the commitment the patched
runtime will read.

The full specification (scheme IDs, derivation, tree format, account and
instruction layouts, the Q-day model) is in
[docs/PROTOCOL.md](docs/PROTOCOL.md).

## Quickstart

Needs Rust and the Solana CLI 4.4 or later (`solana`,
`solana-test-validator`, `cargo build-sbf`): `Create` uses the System
Program's `CreateAccountAllowPrefund`, which older validators reject.

Three scripts in [`examples/`](examples), one per use case, each build the
program and the CLI, start a local validator with the program deployed at the
ID of `target/deploy/solana_pq_key_registry_program-keypair.json`, and run the
matching [recipe](#registering-your-keys) end to end:

```sh
examples/a-imported-keys.sh   # your own PQ keys, wallet seed unreadable
examples/b-keypair-file.sh    # a dedicated keypair file
examples/c-mnemonic.sh        # a mnemonic you hold: register, update, close
```

Each command is printed before it runs. The key files and the validator log
stay in the work directory printed at the end (they hold secret keys in the
clear: delete it when done). The first run builds for a few minutes. Set
`RPC_PORT` to use another port, `SKIP_BUILD=1` to reuse an earlier build, or
`KEEP=1` to leave the validator running and try the commands below by hand.

## CLI

```sh
cargo install --path cli        # installs `solana-pq-key-registry`
```

| Command | Secret | What it does |
|---|---|---|
| `register` | yes | Self-checks every key, then registers the resulting root with a fresh update lock. |
| `update` | yes | Self-checks every key, then replaces the registered root and the update lock. With the same keys, it only rotates the lock. |
| `close` | yes | Deletes the registry and refunds the deposit (`--destination`, default the wallet). |
| `status` | no | Shows a wallet's registered root (`--wallet`, or the wallet named in `--key-file`). With `--key-file` or `--root`, fails unless it matches. |
| `root` | yes | Self-checks every key and prints the root, offline. |
| `self-check --root <BASE64>` | yes | Self-checks every key and compares against a root, offline. |
| `check-key-file <PATH>` | no | Rebuilds the root from the keys in a key file, offline. |
| `kat` | no | Checks the signature backend against every known-answer vector. |
| `schemes` | no | Lists scheme IDs and key and signature sizes. |

Roots are printed and read as base64, as in key files.

By default the commands print only their result. `--verbose` (`-v`) also prints
the wallet and registry addresses, the roots and the self-check progress.

### Registering your keys

Pick the setup that matches what you have. All three assume the program is
deployed at `<PROGRAM_ID>` (until a real ID is set, `--program-id` is
required) and use devnet; replace `-u devnet` for another cluster.

```sh
NET="-u devnet --program-id <PROGRAM_ID>"
```

Each recipe has a script in [`examples/`](examples) that runs it on a local
validator ([`a-imported-keys.sh`](examples/a-imported-keys.sh),
[`b-keypair-file.sh`](examples/b-keypair-file.sh),
[`c-mnemonic.sh`](examples/c-mnemonic.sh)); see the
[Quickstart](#quickstart). Every recipe writes a key file. Back it up with the wallet backup: it lists
the key set and every public key, and `status --key-file` checks it against
the chain at any time.

#### A. You already have PQ keys, and the tool cannot read your wallet seed

For PQ keys generated elsewhere (for example in an HSM) and a wallet that is
only an address to this tool (hardware wallet, remote signer, MPC). The keys are
imported and the update lock comes from a passphrase, so the tool holds no
secret of yours. Needs, per key, the base64 public key in a file and the key
holder's base64 signature of the
[self-check message](docs/PROTOCOL.md#self-check) in another file.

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

#### B. You have no PQ keys and no way to read a wallet seed, or would rather not use it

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

#### C. Your wallet's seed is at hand (a mnemonic you hold, a hardware wallet's recovery phrase)

Everything derives from the wallet, so the wallet backup is the only backup.
The mnemonic is a command-line argument, so this is demo-grade until the
production secret handling in the [TODO](#todo) is done: do not use it on a
wallet that holds real funds.

```sh
M="<your 12 or 24 word mnemonic>"
solana-pq-key-registry register --mnemonic "$M" $NET --key-file keys.json
solana-pq-key-registry status   $NET --key-file keys.json
solana-pq-key-registry update   --mnemonic "$M" $NET --keys 0x0101=2,0x0201=2 --key-file keys-2.json
solana-pq-key-registry close    --mnemonic "$M" $NET
```

Add `--account-index N` for another account of the same mnemonic. The
wallet's secrets stay with the wallet, so a hardware wallet needs nothing
more than its recovery phrase here.

### Which wallet signs

The PQ keys are derived from the ed25519 seed of the wallet that signs, so
every address has its own tree.

- With `--mnemonic`, the wallet is derived at `m/44'/501'/<account-index>'/0'`
  (default index 0), the path most Solana wallets, such as Phantom, use.
- With `--keypair <file>`, the wallet is that keypair. Use this for wallets
  without a derivation path, such as those from `solana-keygen new`.
- `--fee-payer <file>` pays the fees and the deposit, so the wallet itself
  needs no SOL.

`update` and `close` reveal the secret of the current update lock. If such a
transaction does not land, run `update` again (the same keys are fine) until
a new lock is confirmed.

### Wallets without a readable seed

A hardware wallet, a remote signer or a threshold (MPC) key does not give out
its ed25519 seed, so the tool cannot derive PQ keys from it. Such a wallet is
given by `--wallet-address` instead, and then:

- **Every key is imported**: generated elsewhere, for example in an HSM.
  `--import-key SCHEME_ID:KEY_INDEX:PUBLIC_KEY_FILE:SIGNATURE_FILE` (repeat
  it per key) takes the base64 public key and the key holder's signature of
  the self-check message, which the tool verifies. Imported keys can also be
  mixed with derived ones when the seed is readable. The wallet backup does
  not cover an imported key, so keep the key file
  ([Imported keys](docs/PROTOCOL.md#imported-keys)).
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
  [Passphrase lock](docs/PROTOCOL.md#passphrase-lock). `update
  --new-lock-passphrase ASK|FILE` changes it, and also moves a seed-derived lock to a
  passphrase. A lock is never taken as given, so there is no way to register
  one derived elsewhere.
- **The wallet signs elsewhere**, with the two-step flow of the Solana CLI.
  Run `register`, `update` or `close` with `--sign-only`: it signs what it can,
  sends nothing, and prints the blockhash, the message to sign and, for
  `register` and `update`, the nonce of the new lock (one `label: value` line each,
  for scripts). Sign the message with
  the wallet, then within 30 seconds (the blockhash expires after 150 slots)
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

[`examples/a-imported-keys.sh`](examples/a-imported-keys.sh) runs recipe A on a
local validator, with the `holder_key` and `wallet_sign` examples standing in
for the key holder and the wallet. They are not part of the released tool.

### Key sets and key files

- `--keys` picks which keys to commit, as `scheme_id=count` in hex, e.g.
  `--keys 0x0101=2,0x0201=2`. `solana-pq-key-registry schemes` lists the
  IDs. The default is `0x0101=1,0x0201=1,0x0301=1`. A non-default key set is
  needed to rebuild the root, so back it up.
- `--key-file <path>` writes the wallet address, the key set, the root and
  every committed public key (no secrets). It is what a wallet needs after
  Q-day besides its seed. It lists every public key, so keep it private: the
  keys are safest hidden until a spend needs one. `check-key-file` and
  `status --key-file` rebuild the root from it. The CLI never overwrites an
  existing file.

There is no way to register a root computed elsewhere: `register` and
`update` always derive or verify and self-check the keys themselves.

## Development

| Crate | Path | Purpose |
|---|---|---|
| `solana-pq-key-registry-interface` | [`interface/`](interface) | `no_std`, SBF-safe: scheme IDs, key set encoding, Merkle and root hashing, the update lock, account layout, instruction encoding. With `std`: instruction builders and the registry PDA. Shared by the program and clients, and later the runtime. |
| `solana-pq-key-registry-program` | [`program/`](program) | On-chain program (pinocchio): `Create`, `Update`, `Close`. |
| `solana-pq-key-registry-keygen` | [`keygen/`](keygen) | Off-chain: wallet seed → keys → self-checked Merkle tree and root; update lock secrets; key files; known-answer tests. Schemes sit behind a `SignatureBackend` trait. |
| `solana-pq-key-registry` | [`cli/`](cli) | The `solana-pq-key-registry` binary. |

```sh
cargo build-sbf --manifest-path program/Cargo.toml   # the program tests load this .so
cargo build-sbf --manifest-path program/tests/fixtures/cpi-caller/Cargo.toml
cargo test --workspace --release                     # includes the known-answer tests
cargo test -p solana-pq-key-registry --release                  # CLI end to end, against a mock RPC
examples/a-imported-keys.sh                          # end to end on a local validator
# (also b-keypair-file.sh and c-mnemonic.sh; CI runs all three)
```

- `rust-toolchain.toml` pins rustc 1.98.1, which the program tests' harness
  (mollusk-svm 0.18) needs. `cargo build-sbf` uses its own toolchain.
- CI runs `fmt`, `clippy -D warnings`, the tests, the known-answer tests
  through the CLI, and `cargo audit` (ignored advisories are listed with
  reasons in [`.cargo/audit.toml`](.cargo/audit.toml)).
- The signature crates are pinned exactly (`=x.y.z`), because registered
  roots commit to their keygen output. Upgrading one, or replacing it, is
  only allowed if [`keygen/kat/`](keygen/kat) still passes unchanged.
- The pins only bind this repository's own builds, through `Cargo.lock`: a
  crate that uses `solana-pq-key-registry-keygen` as a library resolves its own
  dependencies. So the known answers ship inside the library, and
  `keygen::kat::check(backend, schemes)` checks them at run time. The CLI
  runs it before every self-check.
- `keygen::tree::checked_commitment` is the only API that returns a root,
  and the CLI's `register` and `update` take no root as input, so only a
  self-checked root can be registered.

## TODO

- A real program ID (`PROGRAM_ID` in [`interface/src/lib.rs`](interface/src/lib.rs)
  is all zeros, so `--program-id` is required).
- Our own Falcon (FN-DSA-R3) wrapper in place of `tide-fn-dsa`, then
  replacing every RustCrypto PQ dependency. Each replacement must pass
  `kat::check_all` unchanged.
- Production secret handling: read the mnemonic and BIP39 passphrase from a
  file, stdin or a prompt instead of argv, and zeroize every copy. (The lock
  passphrase already comes from a prompt or a private file.)
- Signing through a hardware wallet directly (for example `usb://ledger`) and
  durable nonces, so the offline signature does not race the blockhash.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for the full text.
