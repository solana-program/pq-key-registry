# PQ key registry protocol (v1)

This is the normative description of everything a wallet, the on-chain
program and, later, the patched validator must agree on. The
[README](../README.md) covers what the project is and how to run it.

- [Conventions](#conventions)
- [Signature schemes](#signature-schemes)
- [Key derivation](#key-derivation)
- [Imported keys](#imported-keys)
- [Key tree](#key-tree)
- [Self-check](#self-check)
- [Key file](#key-file)
- [Update lock](#update-lock)
- [Registry account](#registry-account)
- [Instructions](#instructions)
- [Lifecycle and Q-day](#lifecycle-and-q-day)
- [After the restart (out of scope)](#after-the-restart-out-of-scope)
- [Requirements for other clients](#requirements-for-other-clients)

The values below are frozen for v1: registered roots commit to them. A change
to any of them needs new tags (`.../v2/...`), a new scheme ID, or a new
account version, never an edit in place.

## Conventions

- All integers this spec serializes are little-endian. (BIP32 and HKDF use
  big-endian internally; that is unaffected.)
- `x:u8`, `x:u16`, `x:u32` is the integer `x` serialized in 1, 2 or 4 bytes.
- `[n]` is a byte array of `n` bytes, and `[0; 32]` is 32 zero bytes.
  `x[..n]` is the first `n` bytes of `x`.
- `‖` is concatenation.
- `H` is SHA-256. The tree relies on its second-preimage resistance, about
  128 bits against a quantum attacker (Grover).
- `tag(s) = len(s):u8 ‖ s`. Every domain tag is an ASCII string encoded this
  way wherever it is input to `H` or HKDF, so the encoding stays unambiguous
  even if a later tag is a prefix of an existing one.
- In instruction tables, `[s]` marks a signer account and `[w]` a writable
  one.
- Byte strings in JSON are standard base64 with padding (RFC 4648, section 4).

All domain tags of v1:

| Tag | Input to | Used for |
|---|---|---|
| `solana-pq-key-registry/v1/master` | HKDF-Extract salt | PRK from the wallet seed |
| `solana-pq-key-registry/v1/keygen` | HKDF-Expand info | Keygen seed of each key |
| `solana-pq-key-registry/v1/unlock` | HKDF-Expand info | Unlock secret of the update lock |
| `solana-pq-key-registry/v1/lock` | `H` | Lock from its unlock secret |
| `solana-pq-key-registry/v1/commit-id` | `H` | Commit ID from the unlock secret |
| `solana-pq-key-registry/v1/commit` | `H` | Binding of a commitment's action to the unlock secret |
| `solana-pq-key-registry/v1/leaf` | `H` | Tree leaf |
| `solana-pq-key-registry/v1/node` | `H` | Inner tree node |
| `solana-pq-key-registry/v1/root` | `H` | Registered root from wallet, key set and tree root |
| `solana-pq-key-registry/v1/passphrase` | Argon2id salt | Lock secret from a passphrase |

Two more strings are fixed but are not tags and are never hashed with
`tag()`: `solana-pq-key-registry/v1/self-check`, the message signed in
the [self-check](#self-check), and `solana-pq-key-registry/v1/keys`, the
`format` of the [key file](#key-file).

## Signature schemes

Every parameter set has its own `u16` ID: the high byte is the family, the low
byte the parameter set. `0` means "none". An ID fixes how a derived key pair
is generated from its seed and how the public key is encoded. IDs are never
reused: if either changes, the new behavior gets a new ID.

Signing and verification are not part of this spec. The registry program
stores only a root and never sees a key or a signature, and the self-check
signs and verifies each key with that key's own implementation. Signature
formats matter only to the patched runtime and will be fixed per ID when it
is specified. The signature sizes below are for estimates only.

| ID | Scheme | pk (B) | sig (B) | keygen seed (B) |
|---|---|---|---|---|
| `0x0101` | ML-DSA-44 | 1312 | 2420 | 32 |
| `0x0102` | ML-DSA-65 | 1952 | 3309 | 32 |
| `0x0103` | ML-DSA-87 | 2592 | 4627 | 32 |
| `0x0201` | FN-DSA-R3-512 | 897 | 752 | 48 |
| `0x0202` | FN-DSA-R3-1024 | 1793 | 1462 | 48 |
| `0x0301` | SLH-DSA-SHA2-128s | 32 | 7856 | 48 |
| `0x0302` | SLH-DSA-SHAKE-128s | 32 | 7856 | 48 |
| `0x0303` | SLH-DSA-SHA2-192s | 48 | 16224 | 72 |
| `0x0304` | SLH-DSA-SHAKE-192s | 48 | 16224 | 72 |
| `0x0305` | SLH-DSA-SHA2-256s | 64 | 29792 | 96 |
| `0x0306` | SLH-DSA-SHAKE-256s | 64 | 29792 | 96 |

FN-DSA-R3 signature sizes are the maximum of round-3 Falcon's
variable-length compressed format, which this implementation's self-check
produces; its padded format is a fixed 666 and 1280 bytes.

The keygen seed is the only input to the scheme's deterministic key
generation:

- **ML-DSA** (FIPS 204): the 32-byte seed is passed as the input `ξ` (xi)
  to `ML-DSA.KeyGen_internal(ξ)`.
- **SLH-DSA** (FIPS 205): the `3n`-byte seed is split into three `n`-byte
  inputs and passed to `slh_keygen_internal(SK.seed, SK.prf, PK.seed)`.
- **FN-DSA-R3**: Falcon as submitted to the third round of the NIST PQC
  process (Falcon v1.2), defined by the reference implementation in that
  submission. The round-3 specification does not say how a seed drives key
  generation, so this spec fixes only that step and defers to the reference
  code for the rest:
  - Keygen: the 48-byte seed initializes the reference's SHAKE256 PRNG
    (`shake256_init`, then `shake256_inject(seed)`, then `shake256_flip`),
    which is then the only randomness passed to the reference keygen, with
    `logn = 9` for FN-DSA-R3-512 and `logn = 10` for FN-DSA-R3-1024. This is
    exactly what the reference's NIST API `crypto_sign_keypair` does with
    the 48 bytes it draws from `randombytes`.
  - Public key encoding: a header byte `0x00 + logn` followed by `h` packed
    at 14 bits per coefficient.

  Final FIPS 206 gets its own IDs (`0x0211..`), whether or not it matches;
  `0x0201`/`0x0202` keep meaning round-3 Falcon.

### Known answers

Keygen output must never change for an existing ID. An implementation's
keygen must reproduce these vectors ([`clients/keys/kat/`](../clients/keys/kat))
unchanged:

- ML-DSA and SLH-DSA: NIST ACVP keyGen vectors, two per parameter set.
- FN-DSA-R3: the key pairs of the round-3 submission's KAT files, all of
  them, for both parameter sets. Each KAT entry's `seed` initializes the NIST
  AES-256-CTR DRBG (`randombytes_init`), and the first 48 bytes that DRBG
  outputs are the keygen seed above. The registry commits only to public
  keys, but matching the full key pair shows the implementation follows the
  reference.

## Key derivation

```text
PRK  = HKDF-Extract(salt = tag("solana-pq-key-registry/v1/master"), IKM = wallet_seed)
seed = HKDF-Expand(PRK,
                   info = tag("solana-pq-key-registry/v1/keygen") ‖ scheme_id:u16 ‖ key_index:u16,
                   L    = keygen_seed_len(scheme))
(pk, sk) = Scheme.KeyGen(seed)
```

HKDF uses SHA-256.

- `wallet_seed` is the wallet's 32-byte ed25519 secret seed: the value
  RFC 8032 hashes to get the signing scalar, and the first 32 bytes of a
  Solana keypair file. Every wallet has one, whether it came from a mnemonic
  along any derivation path or was generated at random, so this covers
  keypair files with no mnemonic too. Whatever backs up the wallet (its
  mnemonic or keypair file) also backs up its PQ keys.
- Each wallet address has its own seed, so it has its own tree. Revealing
  keys for one address reveals nothing that links it to another, including
  other addresses from the same mnemonic.
- Derivation must start from the seed, never from the expanded secret key or
  the scalar. A quantum attacker recovers the scalar from the wallet address
  (which *is* the public key), and the scalar is enough to forge ed25519
  signatures. But the scalar is `SHA-512(wallet_seed)[..32]`, clamped, so
  the seed, and everything derived from it here, stays secret.
- All derivation is hardened. There is no PQ equivalent of a BIP32 xpub, so
  every key needs the wallet seed.
- A wallet that cannot run this derivation commits
  [imported keys](#imported-keys) instead. That covers a hardware wallet or
  remote signer that exposes just an ed25519 signing interface and does not
  export the seed, and a threshold (MPC) key, which has no seed at all. v1
  defines no derivation from any other wallet secret: the seed is the only
  one a quantum attacker cannot recover from the address.

## Imported keys

Deriving every key and the update lock from the wallet seed is the default,
and what a wallet should do whenever its client can read the seed: one backup
covers everything, and the client can check everything it registers.

Importing is for advanced users who cannot do that. A wallet may commit
public keys that were generated elsewhere instead of deriving them from its
seed. Such a key is *imported*. Typical cases are PQ keys generated inside
an HSM, and any wallet whose seed the client cannot read. Importing gives up
the single backup and moves checks from the client to whoever holds the
keys, so a client must not import unless the user asks for it explicitly.

- An imported key is any valid key pair of its scheme, with the public key
  in the encoding of its scheme ID. How it was generated is up to its
  holder: the keygen seed, the deterministic keygen and the
  [known answers](#known-answers) apply to derived keys only. An FN-DSA-R3
  key must still be a round-3 Falcon key.
- The secret key must come from fresh randomness. It must not be computed
  from the wallet's ed25519 scalar, from shares of it, or from anything else
  a quantum attacker can recover from public data.
- The [key tree](#key-tree) treats both kinds of key the same. An imported
  key takes a `(scheme_id, key_index)` slot of the key set like any other,
  and its leaf is built from its public key in the same way. A tree may hold
  derived and imported keys side by side. Neither the root nor the chain
  records which keys are imported.
- The client cannot sign with an imported key, so in the
  [self-check](#self-check) the key's holder signs and the client verifies.
- The wallet backup does not cover an imported key. Its holder backs up the
  secret key, and the root cannot be rebuilt without the public key, so the
  [key file](#key-file) must be kept.
- Any committed key can spend alone, so a tree is 1-of-n over its keys.
  Committing one key per party of a threshold wallet lets each party spend
  alone. A wallet that needs a threshold after Q-day keeps it in a multisig
  program whose members each register, or holds its imported key under a
  custody scheme that enforces the threshold itself.
- Imported keys do not change the [update lock](#update-lock). A wallet whose
  client can read the seed derives it from the seed, even if every key it
  commits is imported. One whose client cannot uses a
  [passphrase lock](#passphrase-lock). With imported keys and a passphrase
  lock the client holds no secret of the wallet: it builds the root from the
  wallet address, the key set, the public keys and their self-check
  signatures, and the wallet's signer only signs the transaction with
  ed25519.

## Key tree

A binary Merkle tree of fixed height 5, so it holds up to 32 keys.

```text
leaf      = H(tag("solana-pq-key-registry/v1/leaf") ‖ scheme_id:u16 ‖ key_index:u16 ‖ H(pk))
node      = H(tag("solana-pq-key-registry/v1/node") ‖ left ‖ right)
empty     = [0; 32]                                         (unused leaves)
tree_root = the node at level 5
root      = H(tag("solana-pq-key-registry/v1/root") ‖ wallet:[32] ‖ key_set ‖ tree_root)
```

`root` is the value registered on chain; `wallet` is the 32-byte address
it is registered for, and `key_set` is the encoded [key set](#key-sets).

- The leaf and node tags differ, so a leaf can never be passed off as an
  inner node.
- The root binds the wallet, so a root is valid for one wallet only. Copying
  a root to another wallet's registry, or reusing one tree for several
  wallets, gives a root that no spend from the other wallet can match.
- The leaf takes `H(pk)`, not `pk`. Its input then has a fixed size whatever
  the scheme (public keys run from 32 to 2592 bytes), and the tree can be
  rebuilt and checked against a root from the 32-byte hashes alone, without
  the public keys.
- Every pair is hashed, including pairs of empty leaves: the node above two
  empty leaves is `H(tag(node) ‖ [0; 32] ‖ [0; 32])`, not zero.
- A Merkle proof is exactly 5 sibling hashes, from the leaf up to
  `tree_root`. The leaf's index comes from the key set. Bit `i` of the index
  is 0 if the node at level `i` is a left child (sibling on the right).
- `Create` and `Update` reject an all-zero root. It means nothing to the
  runtime: a real root is a hash output, so the check only catches a client
  that sends an unset buffer.

### Key sets

Which keys a tree holds is given by a *key set*: a list of
`(scheme_id, count)` entries, committing keys `0..count` of each scheme.
A key set always starts with ML-DSA-44: its first entry is `0x0101`, so the
first key, at leaf 0, is always `(0x0101, 0)`. Schemes are unique, counts are
non-zero, and the counts add up to at most 32, so it commits between 1 and 32
keys. Clients and the verification library reject a key set without ML-DSA-44.
The program never sees a key set, only the root, so it cannot enforce this:
a root committing to a key set without ML-DSA-44 can be registered, but no
key can spend with it.
Leaves are packed from index 0 in canonical order (by `scheme_id`, then
`key_index`); the remaining leaves are empty. The text form is
`0x0101=1,0x0201=4,...`.

The root commits to the key set in this encoding:

```text
key_set = n:u8 ‖ n × (scheme_id:u16 ‖ count:u8)     (n entries, sorted by scheme_id)
```

The default key set encodes to 10 bytes: `03 | 01 01 01 | 01 02 01 | 01 03 01`.

Because the root commits to the key set, it fixes which scheme and key index
sits at each leaf, and that every other leaf is empty. Whoever builds the
tree cannot hide an extra key in an unused leaf: a spend carries the key set,
and the runtime accepts a key only at the leaf the key set assigns to its
scheme and key index.

With derived keys only, the root is a function of `(wallet_seed, key_set)`;
the wallet address it binds follows from the seed. With
[imported keys](#imported-keys) it also depends on their public keys. The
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
  key set without it. ML-DSA-44 is the exception: every key set must
  contain it, so retiring it needs a new protocol version.

### Example: the default key set

How the root of the default key set (`0x0101=1,0x0201=1,0x0301=1`) is built.

**1. Derive each committed key and hash it into a leaf.**

```text
                           wallet_seed  (the wallet's 32-byte ed25519 seed)
                                │
             HKDF-SHA256(salt = tag(".../master"))
                                │
        ┌───────────────────────┼───────────────────────┐
        │ info = tag(".../keygen")                      │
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
  leaf₀ = H(tag(".../leaf") ‖ 0x0101 ‖ 0 ‖ H(pk₀))
  leaf₁ = H(tag(".../leaf") ‖ 0x0201 ‖ 0 ‖ H(pk₁))
  leaf₂ = H(tag(".../leaf") ‖ 0x0301 ‖ 0 ‖ H(pk₂))
```

**2. Place the leaves, hash up 5 levels, and bind the wallet and key set.**
The leaves are packed from index 0 in canonical order; the other 29 leaves
are empty.

```text
           ROOT = H(tag(".../root") ‖ wallet ‖ key_set ‖ tree_root)  ◀── stored on chain
                                          │
level 5                               tree_root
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

  every node = H(tag(".../node") ‖ left ‖ right)
  key_set    = 03 | 01 01 01 | 01 02 01 | 01 03 01
```

**3. The Merkle proof of one key.** The key set puts the FN-DSA key at leaf
index 1 (binary `00001`):

```text
bit 0 = 1 → leaf₁ is a right child; sibling leaf₀ is on its left:  n₁,₀ = H(tag ‖ leaf₀ ‖ leaf₁)
bit 1 = 0 → n₁,₀ is a left child; sibling n₁,₁ is on its right:    n₂,₀ = H(tag ‖ n₁,₀ ‖ n₁,₁)
bit 2 = 0 → n₂,₀ is a left child; sibling n₂,₁ is on its right:    n₃,₀ = H(tag ‖ n₂,₀ ‖ n₂,₁)
bit 3 = 0 → n₃,₀ is a left child; sibling n₃,₁ is on its right:    n₄,₀ = H(tag ‖ n₃,₀ ‖ n₃,₁)
bit 4 = 0 →                                                        tree_root = H(tag ‖ n₄,₀ ‖ n₄,₁)
                                                                   ROOT = H(root_tag ‖ wallet ‖ key_set ‖ tree_root)

proof = 5 sibling hashes: [leaf₀, n₁,₁, n₂,₁, n₃,₁, n₄,₁]
```

## Self-check

The program never sees a public key: `Create` and `Update` store whatever 32
bytes the wallet signs. A root whose keys cannot be reproduced or do not work
would go unnoticed until Q-day, when it can no longer be fixed. So a client
must self-check every key before registering a root:

1. Run the known-answer tests for every scheme it derives a key of.
2. Derive every derived key in the key set, and take the public key of every
   [imported](#imported-keys) one.
3. Check each public key's length against the table above.
4. Sign `"solana-pq-key-registry/v1/self-check"` with each key and verify it.
   For an imported key, its holder signs and the client verifies the
   signature against the imported public key.
5. Build the tree from those keys, and the root from the wallet, the key set
   and the tree root.

Only a root obtained this way may be registered.

For an imported key the check shows that the holder could sign with it at
registration. It cannot show that the secret key is backed up.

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

## Key file

A JSON record of the key set and every committed public key. It lets a
wallet build a post-Q-day spend without re-running keygen, and it records the
key set, so a custom key set needs no separate backup.

It holds no secrets, but it lists every public key, so it should be kept
private like the wallet backup: the keys are safest kept hidden until a
spend needs one.

```json
{
  "format": "solana-pq-key-registry/v1/keys",
  "wallet": "<base58 address>",
  "keySet": "0x0101=1,0x0201=1,0x0301=1",
  "root": "<base64>",
  "keys": [
    { "schemeId": "0x0101", "scheme": "MlDsa44", "keyIndex": 0, "publicKey": "<base64>", "imported": false },
    { "schemeId": "0x0201", "scheme": "FnDsaR3_512", "keyIndex": 0, "publicKey": "<base64>", "imported": true }
  ]
}
```

A key file is valid when its keys are exactly the key set in canonical
order, every public key has the right length, and `root` equals the root
built from `wallet`, `keySet` and those public keys, with every other leaf
empty. Proofs are not stored: they follow from the listed keys. `scheme` is
the name of the scheme `schemeId` names (`MlDsa44`, `FnDsaR3_512`, ...),
for people reading the file, and must match it. Field names are camelCase.
Unknown fields are rejected.

`imported` is `true` for an [imported key](#imported-keys) and `false` for
a derived one. It is always present and does not enter the root. It tells the wallet which keys
its seed cannot reproduce: for those, the key file is the record of the
public key, and the secret key is with the key's holder.

`wallet` is required: the address the root is registered for. The root
covers it, so a key file cannot be relabeled for another wallet, and it
says which registry to compare against.

## Update lock

`Update` and `Close` need, on top of the wallet's ed25519 signature, a secret
that only the holder of the wallet seed or of a passphrase can produce. A
forged ed25519 signature alone cannot change or delete a registered root. A
wallet whose client cannot read the seed uses a
[passphrase lock](#passphrase-lock): the same `lock` and `unlock` on chain.

```text
unlock = HKDF-Expand(PRK, info = tag("solana-pq-key-registry/v1/unlock") ‖ lock_nonce:[16], L = 32)
lock   = H(tag("solana-pq-key-registry/v1/lock") ‖ unlock)
```

`PRK` is the one from [Key derivation](#key-derivation). The registry stores
`lock_nonce` and `lock`. `Create` sets them. `Update` reveals the current
`unlock`, which the program checks against `lock`, and stores the next nonce
and lock. `Close` reveals the current `unlock`. Neither says what to change:
that was fixed earlier by a [commitment](#commitments).

- `lock_nonce` is 16 fresh random bytes on every `Create` and `Update`. An
  unlock is public once its transaction is broadcast, so a wallet must never
  set a lock it has set before, including when it registers again after
  `Close`. Random nonces ensure that without the wallet keeping any state.
  Because the nonce is on chain, a wallet restored from its seed reads the
  nonce and derives the current unlock.
- The program cannot check that the next lock was derived correctly. A
  wallet that stores a lock it cannot open loses `Update` and `Close`, and
  the root it registered stays. The program refuses only two locks:
  - the all-zero lock (`ZeroLock`), which, like the all-zero root, catches a
    client that sends an unset buffer;
  - in `Update`, the lock being opened (`LockReused`), whose unlock the same
    transaction reveals.

  A client sets only a lock derived exactly as above, from the wallet seed or
  from a [passphrase](#passphrase-lock), never one it was handed.
- Cost: 48 bytes in the account. An `Update` or `Close` takes two
  transactions, a wait for finality between them, and a deposit for the
  commitment that the second one refunds. The chain verifies no PQ
  signature.

### Commitments

The unlock is a bearer secret: the program stores only its hash, and anyone
who reads it from a broadcast transaction holds it too. If `Update` carried
the new root next to the unlock, whoever saw the transaction before it
landed, and could forge the wallet's ed25519 signature, could send the same
unlock with a root of their own first. So the change is committed before the
unlock is shown:

```text
commit_id = H(tag("solana-pq-key-registry/v1/commit-id") ‖ unlock ‖ index:u8)
binding   = H(tag("solana-pq-key-registry/v1/commit") ‖ unlock ‖ action:[81])
```

1. **`Commit`** creates the commitment account at the PDA
   `[b"commit", wallet, commit_id]` and stores `binding` and `action` in it.
   The unlock is not sent. `index` is 0, unless the accounts below it are
   [taken](#known-limitation-a-lock-can-be-blocked).
2. The wallet waits until that transaction is **finalized**.
3. **`Update`** or **`Close`** sends the unlock and the index, and no
   action. The program checks the unlock against the lock, finds the
   commitment at the address the two give, checks its binding, and does what
   the action says.

A lock has 16 commitment accounts, at the indexes 0 to 15. **The lock's
commitment is the one at the lowest index that was made with the unlock**,
that is, whose binding checks against it. A reveal at an index above 0 also
passes the account of every index below its own, and each of them must hold
a commitment that was not made with the unlock (`LowerCommitUsable`
otherwise, also for an account that is still empty).

`action` is the operation and its fields, 81 bytes:

| Operation | Encoding |
|---|---|
| Update | `1`, `new_root:[32]`, `next_lock_nonce:[16]`, `next_lock:[32]` |
| Close | `2`, `destination:[32]`, 48 zero bytes |

- **A commitment is never replaced.** `Commit` refuses an address that is
  taken (`CommitAlreadyExists`), and no instruction deletes a commitment but
  the reveal that opens it. Once the wallet's commitment is final, the
  unlock can be public: whoever reads it can make commitments with it, but
  only at higher indexes, or at lower ones that are still empty, and a
  reveal opens neither while the wallet's commitment is where it is. The
  reveal does only what was committed, whoever sends it. A reveal that does
  not land is sent again as it is.
- **The wallet cannot change its mind either.** A lock that is committed to
  an update takes no other update and no close: a second commitment made
  with the unlock, at a higher index, is never opened. The wallet finishes
  the committed change, then commits the next one under the new lock.
- **The action is stored in the clear.** It holds nothing secret, and a
  wallet that lost its state, or was interrupted between the two
  transactions, reads what it committed from the chain. It finds the account
  from the unlock, which it derives from the nonce in the registry, by
  reading the indexes from 0 up to the first account that is empty or made
  with the unlock.
- **Finality is the wallet's to wait for.** Until the commitment is final, a
  fork without it lets whoever read the unlock commit first. The program
  cannot see finality. It refuses a reveal less than 32 slots after its
  commitment (`CommitTooRecent`), which rules out both in one transaction
  and a reveal sent right behind its commitment, but is no proof of
  finality. A client must not put the unlock into a transaction, signed or
  not, before the commitment is finalized, together with every account
  below its index: one of those that is missing from the finalized chain is
  an empty index, where whoever reads the unlock can commit. The client
  learns what is finalized from the node it asks, so that node is trusted:
  one that reports a commitment as final when it is not gets the unlock
  revealed too early, which is the one way this design can lose a root.
- **`Commit` is authorized by the wallet's ed25519 signature alone.** It
  cannot ask for the unlock, which must stay secret, and it cannot check
  that `commit_id` belongs to the registered lock. So whoever can sign as
  the wallet can take a commitment account, which is why a lock has 16 of
  them and what the
  [known limitation](#known-limitation-a-lock-can-be-blocked) of the design
  is about.
- `Commit` refuses what the reveal would refuse (a zero root, a zero or
  reused lock, a `Close` into the registry or the commitment account), so
  that the lock's commitment is not one that can never be opened. The reveal
  checks again, against the lock it opens.
- The commitment account holds its own rent-exempt deposit, paid like the
  registry's with a transfer before `Commit`. `Update` sends it to the
  wallet and `Close` to the destination, whoever paid it: a recipient named
  in the reveal could be replaced by whoever reads the unlock. Only the
  commitment that is opened is deleted. The accounts below it, and any
  above it, stay as they are with their deposits: a refund to the wallet
  would go to whoever took them, who can sign as the wallet, and make
  taking an index free. This includes a commitment of the wallet's own that
  ends up above the lock's, for example one made on a fork that lost an
  account below it.

#### Known limitation: a lock can be blocked

Someone who can sign as the wallet can take a commitment account before the
wallet does. They cannot change the root. If they do it for all 16 accounts
of a lock, that lock is unusable.

- **Who.** Anyone who can produce the wallet's ed25519 signature: an
  attacker who forges it, once that is possible, or one who has stolen the
  wallet's key. Nobody else, so for a wallet whose key is safe this cannot
  happen while ed25519 holds.
- **When.** Only between the broadcast of the owner's `Commit` and the slot
  it lands in. The address of a commitment account follows from the unlock
  and the index, so nobody else knows it before that transaction is seen,
  and after it lands the address is taken. Seeing a transaction before it
  lands takes the leader of its slot, or a node it passes on the way there,
  first of all the RPC node the wallet sends it through. A `Commit` that is
  seen and then dropped, not outrun, gives its address away just the same.
- **How.** The attacker reads `commit_id` from the pending transaction and
  sends a `Commit` of their own for it, with any binding and action, that
  lands first. The owner's `Commit` then fails with `CommitAlreadyExists`.
  The attacker cannot compute the binding without the unlock, so their
  account opens nothing (`WrongCommit`).
- **What the owner does.** Commits again at the next index, and reveals
  there. The attacker learns the address of that account only from this
  second `Commit`, and has to outrun it too. Every account they take costs
  them its deposit, which nothing refunds.
- **What it costs the owner if all 16 are taken.** That lock has no
  commitment the owner can make: the wallet can no longer `Update` or
  `Close`. It keeps the root it has, cannot register another one, and does
  not get the registry's deposit back. This is the same state as a lock the
  wallet cannot open.
- **What it never costs.** The root, the lock and the unlock. The unlock is
  not sent before the owner's own commitment is final, and a client checks
  the binding of every commitment it finds, so it never reveals the unlock
  for a foreign one.

The program cannot prevent this altogether. Whatever `Commit` could check
would have to be public, and what is public an attacker can copy from the
pending transaction.

**Why not one commitment account per lock.** That is the simplest form of
this design, and an earlier version of it: the address depends on the unlock
alone, and `Update` and `Close` carry only the unlock. Then a single `Commit`
that is outrun blocks the lock for good. The wallets that need `Update` the
most are the ones whose registered keys are lost or exposed, and after the
[restart](#lifecycle-and-q-day) such a wallet can be spent only with the keys
of the root it is left with. One `Commit` that the attacker sees in time
should not decide that. With 16 accounts they have to see 16 of them in a
row before each lands, and get there first, and the owner can spread the
attempts over time, over leaders and over the nodes it sends through. A
node that the owner keeps sending through and that works with the attacker
sees every one of them, so the owner changes it after the first account
that is taken. The price is one byte in the reveal, and one account
and about 950 compute units in it for every index that was taken.

**Why not any number of them.** A reveal names every account below its own,
so the count is bounded by the transaction size, and the reveal has to stay
cheap at the last index. The accounts have to be named because the rule that
protects the root is "the lowest index made with the unlock". If a reveal
could open a commitment at any address, whoever reads an unlock from a
reveal that fails to land could commit to a root of their own and reveal it
after the delay, and the owner would keep the root only by landing the
reveal again first. This design accepts a lock that can be blocked, at a
cost, in exchange for a root that cannot be replaced.

### Passphrase lock

A wallet whose client cannot read the seed derives the lock secret from a
passphrase instead, as an ssh key is protected by one. A wallet whose client
can read the seed should derive the lock from the seed and use a passphrase
only when there is none. (The CLI lets a seed wallet choose a passphrase
anyway; the lock then stays with the passphrase.) A seed has 256 bits of
entropy and needs no further backup, while a passphrase has far less and is
one more secret to keep. The
secret replaces `wallet_seed` in the derivation above, so the wallet needs
only the passphrase and the nonce on chain to open its current lock:

```text
salt   = tag("solana-pq-key-registry/v1/passphrase") ‖ wallet:[32]
secret = Argon2id(password = NFKC(passphrase) as UTF-8, salt,
                  m = 65536 KiB, t = 3, p = 1, version = 0x13, L = 32)
PRK    = HKDF-Extract(salt = tag("solana-pq-key-registry/v1/master"), IKM = secret)
```

`unlock` and `lock` follow from `PRK` and `lock_nonce` as above. The
parameters are frozen like the tags: a passphrase must open its lock years
later. Memory and passes are the second recommended Argon2id option of
RFC 9106, section 4 (64 MiB, 3 passes), meant for memory-constrained
clients. One lane is used instead of the RFC's four, so that the cost does
not depend on the client's thread count.

- The stored lock and its nonce are public, so anyone who can forge the
  wallet's ed25519 signature can test passphrases against them offline.
  Argon2id only slows that down. The passphrase needs real entropy, at
  least about 80 bits: seven words picked at random from a list of 7776, not
  a phrase a person chose.
- Whoever knows the passphrase opens every lock of this wallet. A forgotten
  passphrase loses `Update` and `Close`, and the root stays.
- It protects the lock only. Keys are never derived from a passphrase.

## Registry account

One account per wallet, at the PDA `[b"registry", wallet]` of the registry
program. It exists only while the wallet has a registered root. Because the
address is derived from the wallet, the runtime finds a wallet's registry
without an index.

114 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `account_version` (= 1; 0 = uninitialized) |
| 1 | 1 | `bump` |
| 2 | 32 | `wallet` |
| 34 | 32 | `root` |
| 66 | 16 | `lock_nonce` |
| 82 | 32 | `lock` |

Fields are bytes and byte arrays, so there is no alignment padding. The
account holds the rent-exempt minimum for 114 bytes,
`(128 + 114) × lamports_per_byte` with the rate from the Rent sysvar. On
2026-12-11 the rate was 2,575 on mainnet and devnet, so the deposit was
623,150 lamports (about 0.00062 SOL); clients should read it from the Rent
sysvar or `getMinimumBalanceForRentExemption` rather than hard-code it. This
is a one-time deposit, not a recurring fee, and `Close` refunds all of it.

### Commitment account

One account per [commitment](#commitments), at the PDA
`[b"commit", wallet, commit_id]`, so up to 16 per lock. The lock's
commitment exists from `Commit` until the `Update` or `Close` that opens it.
An account that was made without the unlock, or above the lock's commitment,
is never opened and stays.

123 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `account_version` (= 1; 0 = uninitialized) |
| 1 | 1 | `bump` |
| 2 | 8 | `slot`, little-endian: the slot of `Commit` |
| 10 | 32 | `binding` |
| 42 | 81 | `action` |

Its deposit is the rent-exempt minimum for 123 bytes, 646,325 lamports
(about 0.00065 SOL) at the rate above, refunded by the reveal that opens
it.

## Instructions

The first byte is the discriminator; the remaining fields are fixed-layout.

| # | Instruction | Data | Accounts |
|---|---|---|---|
| 0 | `Create` | `root:[32]`, `lock_nonce:[16]`, `lock:[32]` | `[s] wallet`, `[w] registry`, `system_program` |
| 1 | `Update` | `unlock:[32]`, `index:u8` | `[s, w] wallet`, `[w] registry`, `[w] commit`, then the commitment accounts of the indexes 0 to `index - 1` |
| 2 | `Close` | `unlock:[32]`, `index:u8` | `[s] wallet`, `[w] registry`, `[w] commit`, `[w] destination`, then the commitment accounts of the indexes 0 to `index - 1` |
| 3 | `Commit` | `commit_id:[32]`, `binding:[32]`, `action:[81]` | `[s] wallet`, `registry`, `[w] commit`, `system_program` |

- **`Create`** stores a non-zero root and a non-zero first lock in a new
  registry.
  It moves no lamports: the PDA must already hold at least the rent-exempt
  minimum, which the client funds with a System Program `Transfer` earlier in
  the same transaction (any account can pay). `Create` then allocates the PDA
  and assigns it to the program with one System Program
  `CreateAccountAllowPrefund` CPI, without funding, signing with the PDA
  seeds. The System Program must be in its accounts, because the runtime
  lets a program invoke only programs passed to it; any other account there
  fails with `ProgramError::IncorrectProgramId`. Lamports already at the PDA
  count toward the deposit, so pre-funding cannot block registration. Fails
  with `AccountNotRentExempt` if the PDA holds less than the minimum, and
  with `AlreadyInitialized` if the wallet already has a registry.

  ```text
  1. System Program Transfer   payer → registry PDA, the rent-exempt minimum minus what it holds
  2. Registry Create           [s] wallet, [w] registry, system_program; root, lock_nonce, lock
  ```
- **`Commit`** creates the [commitment](#commitments) account of `commit_id`
  for a wallet that has a registry, and stores `binding`, `action` and the
  current slot in it. The account is funded and allocated like the registry
  in `Create`. Fails with `CommitAlreadyExists` if the account exists, and
  with the error of the reveal if `action` is one that the reveal refuses.
- **`Update`** checks that `H(tag(lock) ‖ unlock)` equals the stored lock,
  and that `commit` is the commitment of this unlock at `index`: at its PDA
  (`InvalidCommitAddress`; `NoCommit` if there is none), with the binding of
  this unlock (`WrongCommit`), at least 32 slots old (`CommitTooRecent`),
  and to an update (`WrongCommit`). `index` must be below 16
  (`InvalidInstructionData`). Each account below `index` must be at the PDA
  of its own index (`InvalidCommitAddress`) and hold a commitment whose
  binding is not that of this unlock (`LowerCommitUsable`); these accounts
  are only read. It then replaces the root, nonce and
  lock with the committed ones, deletes the commitment and sends its
  lamports to the wallet. The new root and the next lock must be non-zero,
  and the next lock must differ from the stored one: the transaction reveals
  its unlock, so it would protect nothing.
- **`Close`** checks the unlock and the commitments the same way. The
  commitment must be to a close with this `destination` (`WrongCommit`),
  which must be neither the registry nor the commitment account. It then
  deletes both and sends their lamports to `destination`.

Every instruction is authorized by the wallet's ed25519 signature and must be
an instruction of the transaction itself: invoked through CPI, it fails with
`NotTopLevel`. The wallet's signature carries into CPI, so otherwise any
program the wallet signs a transaction for could register its own root and
lock for the wallet, which `Update` and `Close` cannot undo without that
lock's unlock, or take the commitment accounts of a lock.
A PDA signs only through CPI, so PDAs may not register. `Commit`, `Update`
and `Close` also check that the registry is owned by the program, is
initialized, belongs to the signing wallet and sits at its PDA.

Failures that are not specific to the registry return built-in
`ProgramError` variants:

| Error | Meaning |
|---|---|
| `InvalidInstructionData` | Unknown discriminator, data of the wrong length, a `Commit` whose action is not one of the two encodings, or an `Update` or `Close` whose index is 16 or more. |
| `NotEnoughAccountKeys` | Fewer accounts than the instruction takes. |
| `MissingRequiredSignature` | The wallet did not sign. |
| `InvalidArgument` | An account that the instruction writes is not writable: the registry (`Create`, `Update`, `Close`), the commitment (`Commit`, `Update`, `Close`), the wallet (`Update`) or the destination (`Close`). |
| `IncorrectProgramId` | The last account of `Create` or `Commit` is not the System Program. |
| `InvalidSeeds` | `Create` or `Commit` found no valid bump seed for the address of its account; practically unreachable. |
| `AccountNotRentExempt` | `Create` or `Commit` with less than the deposit at the PDA. |
| `IllegalOwner` | A registry or, in `Update` and `Close`, a commitment account (the one that is opened or one below it) owned by neither this program nor the System Program. |
| `InvalidAccountData` | A program account that is not an initialized registry, or in `Update` and `Close` not a commitment (wrong length, `account_version` other than 1, or a malformed action). |
| `ArithmeticOverflow` | `Update` or `Close` would overflow the lamports of the account it pays; unreachable with the real SOL supply. |

Errors from the System Program CPI in `Create` and `Commit` pass through
unchanged.

The program's own errors are `ProgramError::Custom(code)`:

| Code | Error | Meaning |
|---|---|---|
| 0 | `InvalidRegistryAddress` | The registry is not at `[b"registry", wallet]`. |
| 1 | `AlreadyInitialized` | `Create` when the PDA is not an empty System Program account: in practice, the wallet already has a registry. |
| 2 | `Uninitialized` | `Commit`, `Update` or `Close` on a registry account owned by the System Program, so no registry exists. A program-owned account that is not an initialized registry fails with `InvalidAccountData`, and one owned by another program with `IllegalOwner`. |
| 3 | `ZeroRoot` | The root is all zeros. |
| 4 | `WalletMismatch` | The registry belongs to a different wallet. |
| 5 | `InvalidDestination` | A `Close` into the registry or the commitment account. |
| 6 | `WrongUnlock` | The unlock does not hash to the stored lock. |
| 7 | `ZeroLock` | The lock to store is all zeros. |
| 8 | `LockReused` | `Update` would store the lock it opens. |
| 9 | `NotTopLevel` | The instruction was invoked through CPI. |
| 10 | `InvalidCommitAddress` | The commitment account is not at `[b"commit", wallet, commit_id]`. |
| 11 | `CommitAlreadyExists` | `Commit` to an account that already holds a commitment. |
| 12 | `NoCommit` | `Update` or `Close` on a commitment account owned by the System Program, so nothing was committed at that index. |
| 13 | `WrongCommit` | The commitment was not made with the unlock, or is to another operation or destination than the instruction. |
| 14 | `CommitTooRecent` | `Update` or `Close` less than 32 slots after `Commit`. |
| 15 | `LowerCommitUsable` | An account below the index of an `Update` or `Close` is empty, or holds a commitment made with the unlock: the reveal is not for the lock's commitment. |

Compute units, measured under Mollusk: `Create` about 6,200 and `Commit`
3,000 to 4,500 (most of it the PDA bump search and the System Program CPI),
`Update` about 1,900, `Close` about 1,800 (each including two PDA
re-derivations and three more SHA-256: the lock, the commit ID and the
binding). A reveal at an index above 0 adds about 950 for each account
below it, so about 16,000 at the last index.

## Lifecycle and Q-day

```text
Create ──▶ Registered ──Commit, then Update (unlock)──▶ Registered (new root, new lock)
               └──Commit, then Close (unlock)──▶ (no account, rent refunded)

────────────── Q-day: halt, patch validators, restart ──────────────
  Registry state reverted to a snapshot at a slot chosen at the halt.
  ed25519 no longer trusted.
  Patched validators accept a PQ signature from any key in the registered root.
```

There is no feature gate, no on-chain cutoff and no timelock. Once attackers
can forge ed25519 signatures:

- **Registered wallets keep their roots.** `Update` and `Close` need the
  current unlock, which comes from the wallet seed or from a passphrase, and
  an attacker who recovers the signing scalar from the
  address gets neither. A wallet whose last change came before the attack
  has the same root in every later snapshot, so for it the choice of
  snapshot slot does not matter. Registering early protects a wallet whether
  or not that slot is guessed right.
- **Unregistered wallets are open.** `Create` needs only the wallet's
  signature, so an attacker can register its own root, with its own lock,
  for a wallet that has none. Only the rollback undoes that, so for these
  wallets the snapshot must predate the first forgery. Choosing that slot is
  a decision made at the halt, outside this program.
- **Changes during the attack keep their owner, but can be delayed.** A
  reveal shows its unlock as soon as it is broadcast, and by then the
  [commitment](#commitments) is final: whoever sees the unlock can only send
  the same reveal. What an attacker can do is take a commitment account, by
  seeing `Commit` before it lands and creating the account first. The owner
  then commits at the next index. The root stays in any case, and the lock
  is lost only to an attacker who does this 16 times in a row (see
  [the known limitation](#known-limitation-a-lock-can-be-blocked)).
- Legitimate `Create`, `Update` and `Close` after the snapshot slot are
  discarded too. A wallet keeps the root and lock it had at the snapshot.
- After the restart, the patched validators no longer accept ed25519, so
  these instructions stop working on their own.

## After the restart (out of scope)

This repository covers registration only. For context, the validator patch
is expected to work as follows:

- **Spend.** A transaction carries
  `(wallet, key_set, scheme, key_index, pk, proof, pq_signature)` for any
  committed key. The runtime loads `registry(wallet)`, checks that it still
  accepts `scheme`, finds the key's leaf index from `key_set` (rejecting a
  key the key set does not list), rebuilds `tree_root` from the leaf and the
  proof, checks `H(tag(root) ‖ wallet ‖ key_set ‖ tree_root)` against the
  registered root, verifies the signature with `pk`, and treats `wallet` as
  a signer.
  That covers SOL, token accounts, stake and every other authority at once.
  No proof of possession is needed beforehand: inclusion in the root the
  owner committed already shows the key is theirs.
- **Spend size.** The PQ part alone is `key_set + 4 + 160 + pk + sig` bytes.
  With the default key set (10 bytes) that is at most 1,823 bytes for
  FN-DSA-R3-512, 3,906 for ML-DSA-44 and 8,062 for SLH-DSA-SHA2-128s. A
  legacy or v0 transaction holds 1,232 bytes, so none of them fits there. A
  v1 transaction, active on mainnet since epoch 1035, holds 4,096:
  FN-DSA-R3-512 fits with room to spare, ML-DSA-44 leaves 190 bytes for the
  rest of the transaction (its signatures, account keys and instructions),
  and SLH-DSA-SHA2-128s does not fit. Raising the limit further is a separate
  effort.
- **Wallets.** Only ed25519 wallets have registries: PDAs may not register,
  so a PDA stays under the program that derives it.
- **Root rotation** authorized by a PQ signature.
- **Fast PQ verification**, ideally as syscalls in
  [`solana-program/cryptography`](https://github.com/solana-program/cryptography).

## Requirements for other clients

A wallet or SDK that registers roots must:

1. Derive seeds and keys from the wallet's ed25519 seed exactly as in
   [Key derivation](#key-derivation). This is the default. Commit any other
   key only as an [imported key](#imported-keys), and only when the user
   asks for it explicitly.
2. Run the [known-answer tests](#known-answers) for every scheme it derives
   a key of.
3. [Self-check](#self-check) every key and register only the root built from
   that check, never a root received from elsewhere.
4. Derive every [update lock](#update-lock) from the wallet seed and a fresh
   random nonce, or, for a wallet without a readable seed, from a
   [passphrase](#passphrase-lock) the same way, never setting a lock it was
   handed.
5. Commit at the lowest index whose account is empty, after checking that
   no account below it was made with the unlock. Put an unlock into a
   transaction only once the [commitment](#commitments) it opens and every
   account below its index are finalized, its binding checks against that
   unlock and theirs do not, and send the same reveal again if it does not
   land. Read finality from a node it trusts, and after a commitment account
   was taken, send the next `Commit` through another node.
6. Keep the key file, or at least the key set if it is not the default. With
   imported keys, always keep the key file.
