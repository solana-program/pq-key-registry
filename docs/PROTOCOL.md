# PQ key registry protocol (v1)

This is the normative description of everything a wallet, the on-chain
program and, later, the patched validator must agree on. The
[README](../README.md) covers what the project is and how to run it.

- [Conventions](#conventions)
- [Signature schemes](#signature-schemes)
- [Key derivation](#key-derivation)
- [Key tree](#key-tree)
- [Self-check](#self-check)
- [Key file](#key-file)
- [Registry account](#registry-account)
- [Instructions](#instructions)
- [Lifecycle and Q-day](#lifecycle-and-q-day)
- [After the restart (out of scope)](#after-the-restart-out-of-scope)
- [Requirements for other clients](#requirements-for-other-clients)

The values below are frozen for v1: registered roots commit to them. A change
to any of them needs new tags (`.../v2/...`), a new scheme ID, or a new
account version, never an edit in place.

## Conventions

- All integers are little-endian.
- `H` is SHA-256. Solana already uses it and exposes it as a syscall, so
  on-chain Merkle checks are cheap. Its quantum collision resistance is about
  85 bits (BHT); a stronger hash would need new leaf and node tags.
- `‖` is concatenation. Domain tags are ASCII byte strings, without a length
  prefix or terminator.

## Signature schemes

Every parameter set has its own `u16` ID: the high byte is the family, the low
byte the parameter set. `0` means "none". An ID fixes everything a wallet and
the runtime must agree on: key generation from the seed, the public key
encoding, and how signatures are made and verified. IDs are never reused: if
any of that changes, the new behavior gets a new ID.

| ID | Scheme | pk (B) | max sig (B) | keygen seed (B) |
|---|---|---|---|---|
| `0x0101` | ML-DSA-44 | 1312 | 2420 | 32 |
| `0x0102` | ML-DSA-65 | 1952 | 3309 | 32 |
| `0x0103` | ML-DSA-87 | 2592 | 4627 | 32 |
| `0x0201` | FN-DSA-R3-512 | 897 | 752 | 32 |
| `0x0202` | FN-DSA-R3-1024 | 1793 | 1462 | 32 |
| `0x0301` | SLH-DSA-SHA2-128s | 32 | 7856 | 48 |
| `0x0302` | SLH-DSA-SHAKE-128s | 32 | 7856 | 48 |
| `0x0303` | SLH-DSA-SHA2-192s | 48 | 16224 | 72 |
| `0x0304` | SLH-DSA-SHAKE-192s | 48 | 16224 | 72 |
| `0x0305` | SLH-DSA-SHA2-256s | 64 | 29792 | 96 |
| `0x0306` | SLH-DSA-SHAKE-256s | 64 | 29792 | 96 |

The keygen seed is the only input to the scheme's deterministic key
generation:

- **ML-DSA** (FIPS 204): the 32-byte seed is passed as the input `ξ` (xi)
  to `ML-DSA.KeyGen_internal(ξ)`. Signatures are pure ML-DSA with an empty
  context.
- **SLH-DSA** (FIPS 205): the `3n`-byte seed is split into three `n`-byte
  inputs and passed to `slh_keygen_internal(SK.seed, SK.prf, PK.seed)`.
  Signatures are pure SLH-DSA with an empty context.
- **FN-DSA-R3**: Falcon exactly as the `fn-dsa` 0.4.0 crate implements it.
  That crate tracks FN-DSA (FIPS 206), which is not final, so FN-DSA-R3 is
  defined by that version, not by a standard:
  - Keygen: `fn-dsa` 0.4.0's keygen with the 32-byte seed as its only
    randomness.
  - Encodings: round-3 Falcon (public key header `0x00 + logn`, signature
    header `0x30 + logn`, 40-byte nonce, compressed `s2`).
  - Message hashing: `fn-dsa`'s, which round-3 Falcon verifiers reject:
    `mu = SHAKE256(SHAKE256(pk)[..64] ‖ 0x00 ‖ 0x00 ‖ msg)[..64]`, then
    `c = HashToPoint(SHAKE256(nonce ‖ mu))` with 16-bit samples read
    little-endian (raw-message mode, empty context).

  If final FIPS 206 differs in any of these, it gets new IDs (`0x0211..`),
  and `0x0201`/`0x0202` keep meaning what they mean today.

### Known answers

Keygen output must never change for an existing ID. This repository pins the
implementing crates exactly (`=x.y.z`), but the pins only bind its own builds
through `Cargo.lock`: a crate that uses `pq-key-registry-keygen` as a library
resolves its own dependencies. So the known answers ship inside the library
([`keygen/kat/`](../keygen/kat)) and `keygen::kat::check(backend, schemes)`
checks them at run time:

- ML-DSA and SLH-DSA: NIST ACVP keyGen vectors, two per parameter set.
- FN-DSA-R3: `SHA-256(pk)` for a fixed seed (pins keygen) and a fixed
  signature (pins verification), both from `fn-dsa` 0.4.0.

Any replacement implementation must pass these unchanged.

## Key derivation

```text
PRK  = HKDF-Extract(salt = "pq-key-registry/v1/master", IKM = master_secret)
seed = HKDF-Expand(PRK,
                   info = "pq-key-registry/v1/keygen"
                          ‖ account_index:u32 ‖ scheme_id:u16 ‖ key_index:u16,
                   L    = keygen_seed_len(scheme))
(pk, sk) = Scheme.KeyGen(seed)
```

HKDF uses SHA-256.

- `master_secret` is at least 32 bytes.
- All derivation is hardened. There is no PQ equivalent of a BIP32 xpub, so
  every key needs the master secret.
- `account_index` gives each wallet address its own independent tree.
  Revealing keys for one address reveals nothing that links it to another.

### Master secret from a BIP39 mnemonic

So that the wallet's existing mnemonic backup also covers its PQ keys:

```text
bip39_seed    = BIP39 seed(mnemonic, passphrase)       (PBKDF2-HMAC-SHA512, 64 bytes)
master_secret = HMAC-SHA512(key = "pq-key-registry/v1/bip39", bip39_seed)
```

- The master secret comes from the BIP39 seed, never from the wallet's
  ed25519 key. A quantum attacker recovers the ed25519 scalar from the wallet
  address (which *is* the public key), but that scalar is a one-way hash of
  the seed, so the seed and this master secret stay secret.
- By convention, `account_index = i` is the key tree of the wallet at Solana
  path `m/44'/501'/i'/0'`, the path common Solana wallets use. A wallet
  restored from the mnemonic finds its trees without extra metadata.
- A wallet that uses the seed directly, with no derivation path (as
  `solana-keygen new` does), uses `account_index = 0`.

Wallets without a mnemonic can use a random 32-byte master secret
(`solana-pq-key-registry new-secret`), which needs its own backup.

## Key tree

A binary Merkle tree of fixed height 5, so it holds up to 32 keys.

```text
leaf  = H("pq-key-registry/v1/leaf" ‖ scheme_id:u16 ‖ key_index:u16 ‖ H(pk))
node  = H("pq-key-registry/v1/node" ‖ left ‖ right)
empty = [0; 32]                                   (unused leaves)
```

- The leaf and node tags differ, so a leaf can never be passed off as an
  inner node.
- A leaf's position has no meaning: each leaf binds its own scheme ID and
  key index. Any scheme can sit at any position, and neither the program nor
  the runtime needs a table mapping schemes to positions.
- A Merkle proof is a `leaf_index:u16` plus exactly 5 sibling hashes, from
  the leaf up to the root. Bit `i` of `leaf_index` is 0 if the node at level
  `i` is a left child (sibling on the right). A proof with
  `leaf_index ≥ 32` is invalid.
- Every pair is hashed, including pairs of empty leaves: the node above two
  empty leaves is `H(node_tag ‖ 0 ‖ 0)`, not zero.
- The all-zero root is reserved and cannot be registered.

### Key sets

Which keys a tree holds is given by a *key set*: a list of
`(scheme_id, count)` entries, committing keys `0..count` of each scheme.
Schemes are unique and counts non-zero. Leaves are packed from index 0 in
canonical order (by `scheme_id`, then `key_index`); the remaining leaves are
empty. The text form is `0x0101=1,0x0201=4,...`.

The root is a function of `(master_secret, account_index, key_set)`. The
chain stores only the root; the key set is needed off-chain, to rebuild the
tree and produce proofs.

The default key set is one key per family:

| Scheme | Why |
|---|---|
| ML-DSA-44 | Main FIPS lattice scheme. |
| FN-DSA-R3-512 | Smallest signatures, so the cheapest post-Q-day transactions. |
| SLH-DSA-SHA2-128s | Hash-based, so it survives a break of lattices. |

Each key can sign many times, so one per scheme is enough. A wallet that
wants spare keys uses a larger key set.

Adding or deprecating schemes needs no protocol change:

- **New scheme:** assign a new ID. Old roots are unaffected; wallets that
  want it commit a new key set and rotate their root.
- **Broken scheme:** patched validators refuse its ID. Wallets rotate to a
  key set without it.

### Example: the default key set

How the root of the default key set (`0x0101=1,0x0201=1,0x0301=1`) is built.

**1. Derive each committed key and hash it into a leaf.**

```text
                          master_secret  (from the BIP39 mnemonic)
                                │
             HKDF-SHA256(salt = "pq-key-registry/v1/master")
                                │
        ┌───────────────────────┼───────────────────────┐
        │ info = ".../keygen"   │                       │
        │  ‖ account_index      │                       │
        │  ‖ scheme_id          │                       │
        │  ‖ key_index          │                       │
        ▼                       ▼                       ▼
  seed(0x0101, 0)         seed(0x0201, 0)         seed(0x0301, 0)
        │ ML-DSA-44             │ FN-DSA-R3-512         │ SLH-DSA-SHA2-128s
        │ KeyGen                │ KeyGen                │ KeyGen
        ▼                       ▼                       ▼
      pk₀ (1312 B)            pk₁ (897 B)             pk₂ (32 B)
        │                       │                       │
        ▼                       ▼                       ▼
  leaf₀ = H("pq-key-registry/v1/leaf" ‖ 0x0101 ‖ 0 ‖ H(pk₀))
  leaf₁ = H("pq-key-registry/v1/leaf" ‖ 0x0201 ‖ 0 ‖ H(pk₁))
  leaf₂ = H("pq-key-registry/v1/leaf" ‖ 0x0301 ‖ 0 ‖ H(pk₂))
```

**2. Place the leaves and hash up 5 levels.** The leaves are packed from
index 0 in canonical order; the other 29 leaves are empty.

```text
level 5                                   ROOT  ◀── the only value stored on chain
                                     ┌──────┴──────┐
level 4                             n₄,₀          n₄,₁
                                   ┌─┴─┐         ┌─┴─┐
  ...                             ...  ...      ...  ...
                       ┌───────────┴───────────┐
level 2              n₂,₀                     n₂,₁  ...
                 ┌─────┴─────┐           ┌─────┴─────┐
level 1        n₁,₀        n₁,₁        n₁,₂        n₁,₃  ...
              ┌──┴──┐     ┌──┴──┐     ┌──┴──┐     ┌──┴──┐
level 0     leaf₀ leaf₁ leaf₂  0    0     0     0     0   ...  0
  (leaf     ML-DSA FN-DSA SLH-DSA ◀─────── empty: [0; 32] ───────▶
   index)    [0]    [1]    [2]   [3]  [4]   [5]   [6]   [7]  ... [31]

  every node = H("pq-key-registry/v1/node" ‖ left ‖ right)
```

**3. The Merkle proof of one key.** For the FN-DSA key at leaf index 1
(binary `00001`):

```text
bit 0 = 1 → leaf₁ is a right child; sibling leaf₀ is on its left:  n₁,₀ = H(tag ‖ leaf₀ ‖ leaf₁)
bit 1 = 0 → n₁,₀ is a left child; sibling n₁,₁ is on its right:    n₂,₀ = H(tag ‖ n₁,₀ ‖ n₁,₁)
bit 2 = 0 → n₂,₀ is a left child; sibling n₂,₁ is on its right:    n₃,₀ = H(tag ‖ n₂,₀ ‖ n₂,₁)
bit 3 = 0 → n₃,₀ is a left child; sibling n₃,₁ is on its right:    n₄,₀ = H(tag ‖ n₃,₀ ‖ n₃,₁)
bit 4 = 0 →                                                        ROOT = H(tag ‖ n₄,₀ ‖ n₄,₁)

proof = leaf_index (1) + 5 sibling hashes: [leaf₀, n₁,₁, n₂,₁, n₃,₁, n₄,₁]
```

## Self-check

The program never sees a public key: `Create` and `Update` store whatever 32
bytes the wallet signs. A root whose keys cannot be reproduced or do not work
would go unnoticed until Q-day, when it can no longer be fixed. So a client
must self-check every key before registering a root:

1. Run the known-answer tests for every scheme in the key set.
2. Derive every key in the key set.
3. Check each public key's length against the table above.
4. Sign `"pq-key-registry/v1/self-check"` with each key and verify it.
5. Build the tree from those keys.

Only a root obtained this way may be registered. In this repository,
`keygen::tree::checked_commitment` is the only API that returns a root, and
the CLI's `register` and `update` take no root as input.

Measured on an Apple Silicon laptop (release build; derive, keygen, sign and
verify per key):

| Key | Time |
|---|---|
| ML-DSA-44 | ~1 ms |
| FN-DSA-R3-512 | ~4 ms |
| SLH-DSA-SHA2-128s | ~90 ms |
| SLH-DSA-SHAKE-128s | ~630 ms |
| Default key set (3 keys) | ~90 ms |
| 10 keys each of the three default schemes | ~0.9 s |

> **TODO / open question: should we provide a service that checks keys?**
> The self-check above needs the master secret, so it can only run on the
> wallet's side. A service can still check everything that needs no secret,
> from an uploaded [key file](#key-file) alone: the file holds no secrets and
> names its wallet, so the service can verify every key and proof in it and
> compare its root with the wallet's registered root (what
> `check-key-file` and `status --key-file` do locally).
>
> - **What a pass proves:** the root on chain is the one in the file, and
>   the file is internally consistent. It does not prove that the user can
>   sign with those keys or that they come from the user's mnemonic; only
>   the local self-check does.
> - **Privacy:** revealing PQ public keys early is not a security risk, but
>   the service learns which wallet holds which PQ keys, and its
>   `account_index`.
> - **Open points:** who runs it, whether wallets would trust it, and whether
>   a library or wallet integration is enough.

## Key file

A JSON record of every committed public key and its Merkle proof. It holds no
secrets, so it can be shared. It lets a wallet build a post-Q-day spend for
any key without re-deriving the tree, and it records the key set, so a custom
key set needs no separate backup.

```json
{
  "format": "pq-key-registry/v1/keys",
  "wallet": "<base58 address>",
  "account_index": 0,
  "key_set": "0x0101=1,0x0201=1,0x0301=1",
  "root": "<hex>",
  "keys": [
    { "scheme_id": "0x0101", "scheme": "MlDsa44", "key_index": 0, "leaf_index": 0,
      "public_key": "<hex>", "leaf": "<hex>", "proof": ["<hex>", "... 5 hashes"] }
  ]
}
```

A key file is valid when its keys are exactly the key set in canonical
order, and every public key has the right length, hashes to its `leaf`, and
its proof leads to `root`. `scheme` is informational; `scheme_id` is
authoritative. Unknown fields are rejected.

`wallet` is the address the root is registered for. It is optional: the CLI
records it when it knows the signing wallet (`register`, `update`) and leaves
it out otherwise (`root`, `self-check`). It is not covered by the root, so it
says which registry to compare against, and the comparison with the chain is
what checks it.

## Registry account

One account per wallet, at the PDA `[b"registry", wallet]` of the registry
program. It exists only while the wallet has a registered root. Because the
address is derived from the wallet, the runtime finds a wallet's registry
without an index.

72 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `account_version` (= 1; 0 = uninitialized) |
| 1 | 1 | `bump` |
| 2 | 6 | reserved (zero) |
| 8 | 32 | `wallet` |
| 40 | 32 | `root` |

The account holds the rent-exempt minimum for 72 bytes: currently
`(128 + 72) × 6960 = 1,392,000` lamports (about 0.0014 SOL). This is a
one-time deposit, not a recurring fee, and `Close` refunds all of it.

## Instructions

The first byte is the discriminator; the remaining fields are fixed-layout.
`[s]` = signer, `[w]` = writable.

| # | Instruction | Data | Accounts |
|---|---|---|---|
| 0 | `Create` | `root:[32]` | `[s] wallet`, `[sw] payer`, `[w] registry`, `system_program` |
| 1 | `Update` | `new_root:[32]` | `[s] wallet`, `[w] registry` |
| 2 | `Close` | — | `[s] wallet`, `[w] registry`, `[w] destination` |

- **`Create`** creates the PDA, funded by `payer`, and stores a non-zero
  root. If someone already sent lamports to the PDA, it is topped up to
  rent-exempt and allocated and assigned instead, so pre-funding cannot block
  registration. Fails if the wallet already has a registry.
- **`Update`** replaces the root immediately. The new root must be non-zero.
- **`Close`** deletes the registry and sends its lamports to `destination`,
  which must not be the registry itself.

Every instruction is authorized by the wallet's ed25519 signature. `Update`
and `Close` also check that the registry is owned by the program, is
initialized, belongs to the signing wallet and sits at its PDA.

Errors are `ProgramError::Custom(code)`:

| Code | Error | Meaning |
|---|---|---|
| 0 | `NotImplemented` | Reserved; not returned. |
| 1 | `InvalidRegistryAddress` | The registry is not at `[b"registry", wallet]`. |
| 2 | `AlreadyInitialized` | `Create` on a wallet that already has a registry. |
| 3 | `Uninitialized` | `Update` or `Close` on a wallet with no registry. |
| 4 | `ZeroRoot` | The root is all zeros. |
| 5 | `WalletMismatch` | The registry belongs to a different wallet. |
| 6 | `InvalidDestination` | `Close` into the registry itself. |

Compute units, measured under Mollusk: `Create` about 6,000 (most of it the
PDA bump search and the System Program call), `Update` about 560, `Close`
about 500.

## Lifecycle and Q-day

```text
Create ──▶ Registered ──Update──▶ Registered (new root)
               └──Close──▶ (no account, rent refunded)

────────────── Q-day: halt, patch validators, restart ──────────────
  Registry state reverted to the snapshot at the last secure slot.
  ed25519 no longer trusted.
  Patched validators accept a PQ signature from any key in the registered root.
```

There is no feature gate, no on-chain cutoff and no timelock: `Update` and
`Close` take effect immediately. Once attackers can forge ed25519
signatures, they can replace or delete a wallet's root. That does not
survive the restart: the cluster reverts every registry account to a
snapshot taken at the last slot considered secure, before such forgeries were
possible, and the patched validators trust that snapshot. Consequences:

- Choosing the snapshot slot is a decision made at the halt, outside this
  program.
- Legitimate `Create`, `Update` and `Close` after the snapshot slot are
  discarded too. A wallet keeps the root it had at the snapshot.
- After the restart, the patched validators no longer accept ed25519, so
  these instructions stop working on their own.

## After the restart (out of scope)

This repository covers registration only. For context, the validator patch
is expected to work as follows:

- **Spend.** A transaction carries
  `(wallet, scheme, key_index, leaf_index, pk, proof, pq_signature)` for any
  committed key. The runtime loads `registry(wallet)`, checks that it still
  accepts `scheme`, checks `leaf_hash(scheme, key_index, H(pk))` and the
  proof against the root, verifies the signature with `pk`, and treats
  `wallet` as a signer. That covers SOL, token accounts, stake and every
  other authority at once. No proof of possession is needed beforehand:
  inclusion in the root the owner committed already shows the key is theirs.
- **Spend size.** The PQ part alone is `6 + pk + 160 + sig` bytes: about
  1.8 KB for FN-DSA-R3-512, 3.9 KB for ML-DSA-44 and 8.1 KB for
  SLH-DSA-128s, all above today's 1232-byte transaction limit. Raising that
  limit is a separate effort.
- **Root rotation** authorized by a PQ signature.
- **Fast PQ verification**, ideally as syscalls in
  [`solana-program/cryptography`](https://github.com/solana-program/cryptography).

## Requirements for other clients

A wallet or SDK that registers roots must:

1. Derive the master secret, seeds and keys exactly as in
   [Key derivation](#key-derivation).
2. Run the [known-answer tests](#known-answers) for every scheme it commits.
3. [Self-check](#self-check) every key and register only the root built from
   that check, never a root received from elsewhere.
4. Register the tree of `account_index = i` for the wallet at
   `m/44'/501'/i'/0'` (or `account_index = 0` for a wallet without a
   derivation path).
5. Keep the key file, or at least the key set if it is not the default.
