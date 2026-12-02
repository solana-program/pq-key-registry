# pq-key-registry

Lets a Solana wallet commit, today, to a set of post-quantum (PQ) public keys,
so that if ed25519 is ever broken the wallet can still be controlled with those
keys.

A wallet derives PQ key pairs from its existing BIP39 mnemonic, commits to
their public keys in a Merkle root, and registers that root on chain with its
ed25519 signature. If ed25519 falls, validators can be patched to accept a PQ
signature from any committed key in place of the wallet's ed25519 signature.
This repository covers the registration side: deriving the keys, building the
root, and the on-chain registry.

> **Status: demo.** The protocol, key derivation, on-chain program and CLI
> are implemented and tested end to end on a local validator. Nothing has
> been audited, and the program has no fixed program ID yet.

> [!WARNING]
> **Experimental cryptography.** The PQ signature implementations come from
> RustCrypto (`ml-dsa`, `slh-dsa`) and `fn-dsa`. They are pre-1.0 or
> pre-release and unaudited.

> [!WARNING]
> **Demo only: secrets on the command line.** The CLI takes the mnemonic, the
> BIP39 passphrase and the raw master secret as arguments. They end up in
> shell history and are visible to other processes. Do not use it with a
> wallet that holds real funds.

## How it works

```text
 mnemonic ─▶ master secret ─▶ PQ key pairs ─▶ Merkle root ─▶ registry PDA [b"registry", wallet]
            (off-chain, never leaves the wallet)            (on chain, signed with ed25519)
```

1. **Off-chain.** The wallet derives PQ key pairs (by default one each of
   ML-DSA-44, FN-DSA-R3-512 and SLH-DSA-SHA2-128s) from its mnemonic,
   self-checks that every key works, and commits to their public keys in a
   Merkle root.
2. **Before Q-day.** The wallet registers the root in its registry account,
   authorized by its ed25519 signature. It can replace the root or close the
   account at any time. The account costs a refundable deposit of about
   0.0014 SOL.
3. **Q-day (not this repository).** The cluster halts and restores registry
   state from a snapshot taken before ed25519 forgeries were possible.
   Patched validators then stop trusting ed25519 and instead accept a PQ
   signature from any key in the wallet's registered root, with its Merkle
   proof.

The registry program cannot move funds on its own. Every program (System,
Token, Stake, ...) decides authority by whether the wallet *signed*, and only
the runtime decides that. The program just records the commitment the patched
runtime will read.

The full specification (scheme IDs, derivation, tree format, account and
instruction layouts, the Q-day model) is in
[docs/PROTOCOL.md](docs/PROTOCOL.md).

## Quickstart

Needs Rust and the Solana CLI (`solana`, `solana-test-validator`,
`cargo build-sbf`).

```sh
scripts/demo.sh
```

It builds the program and the CLI, starts a local validator with the program
deployed at the ID of `target/deploy/pq_key_registry_program-keypair.json`,
funds a fee payer, and then, for the wallet of a public BIP39 test mnemonic:

1. `register`: derives and self-checks the default key set, writes a key
   file, and registers its root.
2. `status --key-file`: confirms, with no secret, that the registered root
   matches the key file.
3. `update`: rotates to a different key set, then checks it with `status`
   and `check-key-file`.
4. `close`: deletes the registry and refunds the deposit; `status` then shows
   no registered root.

Each command is printed before it runs. The key files and the validator log
stay in the work directory printed at the end. Set `RPC_PORT` to use another
port, or `KEEP=1` to leave the validator running.

## CLI

```sh
cargo install --path cli        # installs `solana-pq-key-registry`
```

| Command | Secret | What it does |
|---|---|---|
| `register` | yes | Self-checks every key, then registers the resulting root. |
| `update` | yes | Self-checks every key, then replaces the registered root. |
| `close` | yes | Deletes the registry and refunds the deposit (`--destination`, default the wallet). |
| `status` | no | Shows a wallet's registered root (`--wallet`, or the wallet named in `--key-file`). With `--key-file` or `--root`, fails unless it matches. |
| `root` | yes | Self-checks every key and prints the root, offline. |
| `self-check --root <HEX>` | yes | Self-checks every key and compares against a root, offline. |
| `check-key-file <PATH>` | no | Verifies every leaf and Merkle proof in a key file, offline. |
| `kat` | no | Checks the signature backend against every known-answer vector. |
| `schemes` | no | Lists scheme IDs and key and signature sizes. |
| `new-secret` | no | Prints a random master secret, for wallets without a mnemonic. |

Example against devnet, with the program deployed at `$PROGRAM_ID`:

```sh
M="word1 word2 ... word24"      # demo only, see the warning above
NET="-u devnet --program-id $PROGRAM_ID"
solana-pq-key-registry register --mnemonic "$M" $NET --key-file keys.json
solana-pq-key-registry status   $NET --key-file keys.json    # wallet read from the key file
solana-pq-key-registry update   --mnemonic "$M" $NET --keys 0x0101=2,0x0201=2 --key-file keys-2.json
solana-pq-key-registry close    --mnemonic "$M" $NET
```

### Which wallet signs

- With `--mnemonic`, the wallet is derived at `m/44'/501'/<account-index>'/0'`
  (default index 0), the path most Solana wallets, such as Phantom, use. Its PQ
  key tree uses the same index, so a tree is always registered for its own
  wallet.
- `solana-keygen new` wallets are different: they use the BIP39 seed
  directly, without a derivation path, so `--mnemonic` alone derives a
  different address. For those, pass the keypair file too:
  `--keypair ~/.config/solana/id.json --mnemonic "$M"` (account index 0).
- `--keypair` is also required with `--master-secret`.
- `--fee-payer <file>` pays the fees and the deposit, so the wallet itself
  needs no SOL.

### Key sets and key files

- `--keys` picks which keys to commit, as `scheme_id=count` in hex, e.g.
  `--keys 0x0101=2,0x0201=2`. `solana-pq-key-registry schemes` lists the
  IDs. The default is `0x0101=1,0x0201=1,0x0301=1`. A non-default key set is
  needed to rebuild the root, so back it up.
- `--key-file <path>` writes every committed public key with its Merkle proof
  (no secrets), the key set and, for `register` and `update`, the wallet
  address. It is what a wallet needs after Q-day besides the mnemonic, and it
  is safe to share, e.g. to have someone else check it against the chain.
  The CLI never overwrites an existing file.

There is no way to register a root computed elsewhere: `register` and
`update` always derive and self-check the keys themselves.

## Development

| Crate | Path | Purpose |
|---|---|---|
| `pq-key-registry-interface` | [`interface/`](interface) | `no_std`, SBF-safe: scheme IDs, Merkle hashing, account layout, instruction encoding. With `std`: instruction builders and the registry PDA. Shared by the program and clients, and later the runtime. |
| `pq-key-registry-program` | [`program/`](program) | On-chain program (pinocchio): `Create`, `Update`, `Close`. |
| `pq-key-registry-keygen` | [`keygen/`](keygen) | Off-chain: mnemonic → master secret → keys → self-checked Merkle tree; key files; known-answer tests. Schemes sit behind a `SignatureBackend` trait. |
| `solana-pq-key-registry` | [`cli/`](cli) | The `solana-pq-key-registry` binary. |

```sh
cargo build-sbf --manifest-path program/Cargo.toml   # the program tests load this .so
cargo test --workspace --release                     # includes the known-answer tests
scripts/demo.sh                                      # end to end on a local validator
```

- `rust-toolchain.toml` pins rustc 1.98.1, which the program tests' harness
  (mollusk-svm 0.18) needs. `cargo build-sbf` uses its own toolchain.
- CI runs `fmt`, `clippy -D warnings`, the tests, the known-answer tests
  through the CLI, and `cargo audit` (ignored advisories are listed with
  reasons in [`.cargo/audit.toml`](.cargo/audit.toml)).
- The signature crates are pinned exactly, because registered roots commit
  to their keygen output. Upgrading one, or replacing it, is only allowed if
  [`keygen/kat/`](keygen/kat) still passes unchanged.

## TODO

- A real program ID (`PROGRAM_ID` in [`interface/src/lib.rs`](interface/src/lib.rs)
  is all zeros, so `--program-id` is required).
- Our own Falcon (FN-DSA-R3) implementation, replacing every RustCrypto PQ
  dependency.
- Production secret handling: read the mnemonic and passphrase from a file,
  stdin or a prompt instead of argv, and zeroize every copy.

## License

Apache-2.0
