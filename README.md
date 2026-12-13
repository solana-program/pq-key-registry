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

```sh
scripts/demo.sh
```

It builds the program and the CLI, starts a local validator with the program
deployed at the ID of `target/deploy/solana_pq_key_registry_program-keypair.json`,
funds a fee payer, and then, for the wallet of a public BIP39 test mnemonic:

1. `register`: derives and self-checks the default key set, writes a key
   file, and registers its root.
2. `status --key-file`: confirms, with no secret, that the registered root
   matches the key file.
3. `update`: rotates to a different key set, then checks it with `status`
   and `solana-pq-keygen check-key-file`.
4. `close`: deletes the registry and refunds the deposit; `status` then shows
   no registered root.

5. A second wallet whose seed the tool never reads, as with a hardware
   wallet: its key is imported, its update lock comes from a passphrase, and
   its transaction is signed in a separate step (see
   [Wallets without a readable seed](#wallets-without-a-readable-seed)).

Each command is printed before it runs. The key files and the validator log
stay in the work directory printed at the end. Set `RPC_PORT` to use another
port, or `KEEP=1` to leave the validator running.

## CLI

Two binaries, like `solana-keygen` and `solana`:

```sh
cargo install --path clients/keygen-cli   # `solana-pq-keygen`: offline, no network code
cargo install --path clients/cli          # `solana-pq-key-registry`: talks to the cluster
```

`solana-pq-keygen` derives, checks and stores keys. It is a small binary whose
dependency tree has no RPC or network crate, so it can run next to secrets and
never reach the internet. `solana-pq-key-registry` registers and looks up roots
on chain; it derives and self-checks the keys itself, so it takes the same
wallet and key options.

| Binary | Command | Secret | What it does |
|---|---|---|---|
| `solana-pq-keygen` | `root` | yes | Self-checks every key and prints the root, offline. `--key-file` and `--secret-dir` write the public keys and the secrets. |
| | `self-check --root <BASE64>` | yes | Self-checks every key and compares against a root, offline. |
| | `check-key-file <PATH>` | no | Rebuilds the root from the keys in a key file, offline. |
| | `kat` | no | Checks the signature backend against every known-answer vector. |
| | `schemes` | no | Lists scheme IDs and key and signature sizes. |
| `solana-pq-key-registry` | `register` | yes | Self-checks every key, then registers the resulting root with a fresh update lock. |
| | `update` | yes | Self-checks every key, then replaces the registered root and the update lock. With the same keys, it only rotates the lock. |
| | `close` | yes | Deletes the registry and refunds the deposit (`--destination`, default the wallet). |
| | `status` | no | Shows a wallet's registered root (`--wallet`, or the wallet named in `--key-file`). With `--key-file` or `--root`, fails unless it matches. |

Roots are printed and read as base64, as in key files.

Every option of every command is in [`docs/CLI.md`](docs/CLI.md), generated
from `--help` by `scripts/gen-cli-docs.sh`.

By default the commands print only their result. `--verbose` (`-v`) also prints
the wallet and registry addresses, the roots and the self-check progress.

Example against devnet, with the program deployed at `$PROGRAM_ID`:

```sh
NET="-u devnet --program-id $PROGRAM_ID"
solana-pq-key-registry register --mnemonic ASK $NET --key-file keys.json
solana-pq-key-registry status   $NET --key-file keys.json    # wallet read from the key file
solana-pq-key-registry update   --mnemonic ASK $NET --keys 0x0101=2,0x0201=2 --key-file keys-2.json
solana-pq-key-registry close    --mnemonic ASK $NET
# or read the words from a file only you can read (chmod 600):
# solana-pq-key-registry register --mnemonic ./wallet.mnemonic $NET --key-file keys.json
```

### Which wallet signs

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

If the wallet has a BIP39 passphrase (the "25th word"), add
`--bip39-passphrase ASK|FILE` (the first line of the file). Add
`--account-index N` for another account of the same mnemonic. The
wallet's secrets stay with the wallet, so a hardware wallet needs nothing
more than its recovery phrase here.

### Storing the secret keys

By default the tool stores no secret: every PQ key is derived from the wallet
seed when needed. To keep the secrets of the derived keys on their own, for
example to hand one to a signer that must not see the wallet seed, add
`--secret-dir DIR` to `solana-pq-keygen root` or `self-check`, or to
`solana-pq-key-registry register` or `update`. It writes
one base64 file per derived key, `SCHEME-INDEX.seed`, to `DIR` (created
owner-only, never overwriting). `--secret-format` (`seed` or `secret-key`) picks what is in it:

- `seed` (the default): the 32 to 96 bytes (by scheme) that the scheme's deterministic key
  generation takes, the output of the HKDF step in
  [docs/PROTOCOL.md](docs/PROTOCOL.md). It is small, and it regenerates both
  the secret key and the public key with any backend that passes the
  known-answer tests.
- `secret-key`: the expanded secret key, ready to sign with (`SCHEME-INDEX.sk`). Larger
  (1281 bytes for FN-DSA-R3-512), but it needs no key generation. For
  ML-DSA the secret key is the 32-byte seed itself, so `secret-key` and `seed` files
  hold the same bytes.

```sh
solana-pq-keygen root --mnemonic ASK --secret-dir ./pq-secrets --secret-format seed
```

Each file is a secret: whoever reads it can sign with that key, so keep the
directory as private as the wallet backup. A file holds one key only, not the
wallet seed. Imported keys are skipped, as this tool never held them. With
`register` and `update`, the files are written once the transaction is
confirmed, like the key file.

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

```sh
# DEMO ONLY, an example that is not part of the released tool: ml.pk, ml.sig, ml.sk
cargo run --release -p solana-pq-key-registry-cli --example holder_key -- 0x0101 ml
REGISTER="register --wallet-address $WALLET $NET --keys 0x0101=1 \
    --import-key 0x0101:0:ml.pk:ml.sig --lock-passphrase ASK --key-file keys.json"
solana-pq-key-registry $REGISTER --sign-only
# ... prints BLOCKHASH, the message and NONCE; sign the message with the wallet ...
solana-pq-key-registry $REGISTER --blockhash "$BLOCKHASH" --lock-nonce "$NONCE" \
    --signer "$WALLET=$SIG"
```

### Key sets and key files

- `--keys` picks which keys to commit, as `scheme_id=count` in hex, e.g.
  `--keys 0x0101=2,0x0201=2`. `solana-pq-keygen schemes` lists the
  IDs. ML-DSA-44 (`0x0101`) is mandatory: every key set starts with it, so
  the first key is always ML-DSA-44. The default is
  `0x0101=1,0x0201=1,0x0301=1`. A non-default key set is
  needed to rebuild the root, so back it up.
- `--key-file <path>` writes the wallet address, the key set, the root and
  every committed public key (no secrets). It is what a wallet needs after
  Q-day besides its seed. It lists every public key, so keep it private: the
  keys are safest hidden until a spend needs one. `solana-pq-keygen check-key-file` and
  `solana-pq-key-registry status --key-file` rebuild the root from it. The CLI never overwrites an
  existing file.

There is no way to register a root computed elsewhere: `register` and
`update` always derive or verify and self-check the keys themselves.

## Development

| Crate | Path | Purpose |
|---|---|---|
| `solana-pq-key-registry-interface` | [`interface/`](interface) | `no_std`, SBF-safe: scheme IDs, key set encoding, Merkle and root hashing, the update lock, account layout, instruction encoding. With `std`: instruction builders and the registry PDA. Shared by the program and clients, and later the runtime. |
| `solana-pq-key-registry-program` | [`program/`](program) | On-chain program (pinocchio): `Create`, `Update`, `Close`. |
| `solana-pq-key-registry-keygen` | [`clients/keygen/`](clients/keygen) | Off-chain: wallet seed → keys → self-checked Merkle tree and root; update lock secrets; key files; known-answer tests. Schemes sit behind a `SignatureBackend` trait. |
| `solana-pq-key-registry-cli-common` | [`clients/cli-common/`](clients/cli-common) | Wallet, key set, key file and secret handling shared by both binaries. No network code. |
| `solana-pq-keygen` | [`clients/keygen-cli/`](clients/keygen-cli) | The offline binary: derive, check and store keys. |
| `solana-pq-key-registry` | [`clients/cli/`](clients/cli) | The on-chain binary: `register`, `update`, `close`, `status`. |

```sh
cargo build-sbf --manifest-path program/Cargo.toml   # the program tests load this .so
cargo build-sbf --manifest-path program/tests/fixtures/cpi-caller/Cargo.toml
cargo test --workspace --release                     # includes the known-answer tests
cargo test -p solana-pq-key-registry-cli --release                  # CLI end to end, against a mock RPC
scripts/demo.sh                                      # end to end on a local validator
```

- `rust-toolchain.toml` pins rustc 1.98.1, which the program tests' harness
  (mollusk-svm 0.18) needs. `cargo build-sbf` uses its own toolchain.
- CI runs `fmt`, `clippy -D warnings`, the tests, the known-answer tests
  through the CLI, and `cargo audit` (ignored advisories are listed with
  reasons in [`.cargo/audit.toml`](.cargo/audit.toml)). `fmt`, `clippy` and
  `doc` use the nightly pinned in `Cargo.toml`
  (`workspace.metadata.toolchains.nightly`), as in the other
  `solana-program` repositories: run them through `make`, for example
  `make clippy-clients-keygen`.
- The signature crates are pinned exactly (`=x.y.z`), because registered
  roots commit to their keygen output. Upgrading one, or replacing it, is
  only allowed if [`clients/keygen/kat/`](clients/keygen/kat) still passes unchanged.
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
- Read secrets from stdin too, for pipelines, and encrypt the secret files
  that `--secret-dir` writes.
- Signing through a hardware wallet directly (for example `usb://ledger`) and
  durable nonces, so the offline signature does not race the blockhash.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for the full text.
