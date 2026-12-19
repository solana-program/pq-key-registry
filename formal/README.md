# Formal verification

Machine-checked proofs, in [Lean 4](https://lean-lang.org), about the protocol
of [`docs/PROTOCOL.md`](../docs/PROTOCOL.md) and the program that implements
it. They cover the on-chain half of the project: the key set, the key tree,
the authorization of `Update` and `Close`, and the three instructions. Key
derivation and the clients are not covered.

```sh
make check-formal        # from the repository root; needs elan on PATH
```

The build fails on any error, warning, `sorry` or failed known answer. It
uses no library but Lean's own, and no axiom beyond Lean's three standard
ones (`propext`, `Classical.choice`, `Quot.sound`).

## What is proved

The two main results are in [`Security.lean`](PqKeyRegistry/Security.lean).
They hold over every history: any sequence of the program's instructions, by
anyone, with any ed25519 signatures, mixed with anything else the chain does
to the accounts.

- **`registry_protected`: a registered root is protected by its ML-DSA-44
  key.** The registry of a wallet stays exactly as it is (root, creation slot
  and sequence number) unless some instruction carried a signature that
  verifies under the ML-DSA-44 key of the registered root, of an `Update` or
  `Close` message for exactly that state, in a slot its expiry allows. The
  wallet's ed25519 signature does not appear in the statement: it is not
  enough.
- **`no_replay`: a signature is good once.** No two instructions of a history
  are authorized by the same message. That covers a second use on the same
  registry, a use on another wallet's registry, and a use on a registry
  created again after `Close`.

They rest on these, each a theorem of its own:

| Theorem | File | Statement |
|---|---|---|
| `processInstruction_sound` | `Spec.lean` | The program refines the specification `Transition`: a successful instruction ran at the top level, was signed by the wallet, met every condition of `Create`, `Update` or `Close`, and changed the accounts as specified and no others. |
| `message_inj` | `Authorization.lean` | The message determines the program, the wallet, the creation slot, the sequence number, the expiry, the root, and the new root or destination. An `Update` message is never a `Close` message. |
| `keyIsRegistered_unique` | `Authorization.lean` | A registered root has one authorizing key. |
| `keyIsRegistered_keyRoot` | `Authorization.lean` | Every root built from a canonical key set can authorize: its ML-DSA-44 key, with the compact proof of leaf 0, is accepted. |
| `verifyKey_unique` | `Merkle.lean` | A registered root is good for one wallet and one key set, and holds one key per scheme. |
| `verifyKey_keyRoot` | `Tree.lean` | Every key of a key set is accepted with the proof of its leaf. |
| `treeRootFromProof_sound` | `Tree.lean` | Only the leaf of the tree at an index has a proof for that index. |
| `expandProof_proofOf`, `expandProof_some` | `Tree.lean`, `Merkle.lean` | A compact proof expands to the full proof, and a proof has one compact form. |
| `leafHash_ne_nodeHash` | `Merkle.lean` | A leaf is never an inner node. |
| `Canonical.leafIndex_mlDsa44`, `Canonical.schemes_increasing` | `KeySet.lean` | In a key set that `parse` accepts, the ML-DSA-44 key is at leaf 0 and no scheme is listed twice. |
| `splitPrefix_append` | `KeySet.lean` | The key set encoding gives its own length. |

## How the model follows the implementation

The model is written by hand, one Lean definition per Rust function, with the
same checks in the same order and the same errors.

| Lean | Rust |
|---|---|
| [`Scheme.lean`](PqKeyRegistry/Scheme.lean) | [`interface/src/scheme.rs`](../interface/src/scheme.rs) |
| [`KeySet.lean`](PqKeyRegistry/KeySet.lean) | [`interface/src/key_set.rs`](../interface/src/key_set.rs) |
| [`Merkle.lean`](PqKeyRegistry/Merkle.lean) | [`interface/src/merkle.rs`](../interface/src/merkle.rs) |
| [`Authorization.lean`](PqKeyRegistry/Authorization.lean) | [`interface/src/authorization.rs`](../interface/src/authorization.rs), [`state.rs`](../interface/src/state.rs) |
| [`Program.lean`](PqKeyRegistry/Program.lean) | [`program/src/lib.rs`](../program/src/lib.rs), [`interface/src/error.rs`](../interface/src/error.rs) |

Nothing checks mechanically that the two say the same. Two things stand in
for that:

- [`Vectors.lean`](PqKeyRegistry/Vectors.lean) runs the model, with the
  SHA-256 of [`Sha256.lean`](PqKeyRegistry/Sha256.lean), on the inputs of the
  unit tests of `interface/` and requires the same outputs: the three hashes,
  the canonical and non-canonical key sets, the compact proofs, the message
  bytes and the expiry. A wrong tag, field order or byte order fails the
  build.
- A change to one of the Rust files above needs the same change to its Lean
  file. A new unit test with a fixed answer should be copied into
  `Vectors.lean`.

## What is assumed

The theorems are about the model, under these assumptions.

- **SHA-256 has no collisions.** `H` is a parameter, and the theorems about
  the tree assume `CollisionFree H`. No hash function is injective, so read
  such a theorem as "the statement holds, or `H` has a collision"
  (`collision_or`). `no_replay` and `processInstruction_sound` do not need
  the assumption.
- **ML-DSA-44 is a parameter.** `mlDsaVerify` stands for FIPS 204
  `ML-DSA.Verify`. Nothing is assumed about it: the theorems say which
  signature must verify, and unforgeability then says who could have made it.
- **Program-derived addresses** are two parameters, `findPda` and
  `derivePda`, with nothing assumed about them.
- **The runtime** (`EnvStep`): time does not go back, only the program
  changes the owner or the data of an account it owns, and an account handed
  to the program by another owner has zeroed data. The System Program CPI in
  `Create` succeeds on an empty account that the System Program owns.
- **A history is one chain.** A rollback of the chain's state to a snapshot,
  as planned for Q-day, is not a step of `Reach`: after one, an authorization
  published since the snapshot fits the restored state again until it
  expires.

Three places where the model is simpler than the code, and why it loses
nothing:

- Account data is a `Registry` or not, never bytes. `Registry` has no padding
  and every bit pattern is valid, so the zero-copy cast is a bijection on the
  first 82 bytes.
- `empty_siblings` multiplies with `saturating_mul`, the model exactly. The
  product is only compared with a `usize`, and where it saturates both are at
  least that.
- `check_signature` copies the message into a fixed buffer, the model
  concatenates. `message_length_le` shows that the message fits.

## What is not covered

- Key derivation (HKDF, the keygen of each scheme), the known answers of
  `clients/keys`, the self-check, the key file and the command line tools.
- The inside of SHA-256 and of ML-DSA-44 verification, including the
  `solana-ml-dsa` crate.
- The compilation of the program to SBF, `pinocchio`, `wincode`, and the
  runtime itself.
- Liveness of the whole instruction: that a correct `Update` or `Close`
  succeeds is proved for its key check (`keyIsRegistered_keyRoot`) only.
- Lamports, beyond what `Transition` says `Close` does with them.
- The spend check of the patched validator, beyond `verifyKey`.
