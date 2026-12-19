import PqKeyRegistry.Sha256
import PqKeyRegistry.Program

/-!
# Known answers

The unit tests of the implementation, run on the model with SHA-256: the same
inputs must give the same outputs. A model that drifts from the
implementation, in a tag, a field order or a byte order, fails here.
-/

namespace PqKeyRegistry.Vectors

def hex (bytes : Bytes) : String :=
  String.ofList (bytes.flatMap fun b => [Nat.digitChar (b.toNat / 16), Nat.digitChar (b.toNat % 16)])

/-- `[byte; 32]`. -/
def fill (byte : UInt8) : Bytes32 := ⟨List.replicate 32 byte, by simp⟩

/-! FIPS 180-4 examples: one block, two blocks, and the empty message. -/

#guard hex (sha256 (ascii "abc")).bytes ==
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
#guard hex (sha256 (ascii "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")).bytes ==
  "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
#guard hex (sha256 []).bytes ==
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

/-! `merkle.rs`, `hashes_use_length_prefixed_tags`. -/

def defaultKeySet : EncodedKeySet := ⟨[3, 1, 1, 1, 2, 1, 3]⟩

#guard hex (nodeHash sha256 emptyLeaf emptyLeaf).bytes ==
  "18eec22946d429680b2888948213af05560bfbd60004f0f9e64f4d78e3baa7dc"
#guard hex (leafHash sha256 .fnDsaR3_512 (fill 9)).bytes ==
  "1e0bb01a6ec42b8436b5707b454a4e3a5bc6e2448976f42efcd3eaef3e999d9e"
#guard hex (registeredRoot sha256 (fill 1) defaultKeySet (fill 2)).bytes ==
  "47f232aa2c7c2e89a86cff856c4c6db1c083fdf3c12c7f9471f3d9a969a86c05"

/-! `key_set.rs`, `default_key_set` and `rejects_non_canonical`. -/

/-- Why `bytes` is not a canonical key set, if it is not. -/
def parseError (bytes : Bytes) : Option KeySetError :=
  match EncodedKeySet.parse bytes with
  | .ok _ => none
  | .error why => some why

#guard (EncodedKeySet.parse defaultKeySet.bytes).toOption == some defaultKeySet
#guard defaultKeySet.len == 3
#guard defaultKeySet.leafIndex .mlDsa44 == some 0
#guard defaultKeySet.leafIndex .fnDsaR3_512 == some 1
#guard defaultKeySet.leafIndex .slhDsaSha2_128s == some 2
#guard defaultKeySet.leafIndex .mlDsa65 == none

open KeySetError in
#guard [([], empty), ([0], empty), ([1, 1], badLength), ([1, 1, 1, 0], badLength),
    ([1, 0x99, 0x99], unknownScheme 0x9999), ([2, 1, 2, 1, 1], notIncreasing .mlDsa44),
    ([2, 1, 1, 1, 1], notIncreasing .mlDsa44), ([1, 2, 1], missingMlDsa44),
    ([2, 1, 2, 1, 3], missingMlDsa44)].all fun (bad, why) => parseError bad == some why

/-! `merkle.rs`, `compact_proofs_leave_out_empty_subtrees`: (keys, leaf,
siblings kept), and the compact form expands back to the proof of the tree. -/

def leaves (numKeys j : Nat) : Hash :=
  if j < numKeys then leafHash sha256 .mlDsa44 (sha256 [UInt8.ofNat j]) else emptyLeaf

#guard [(1, 0, 0), (2, 0, 1), (2, 1, 1), (3, 0, 2), (3, 2, 1), (4, 3, 2), (5, 0, 3), (5, 4, 1),
    (17, 16, 1), (17, 0, 5), (32, 31, 5)].all fun (numKeys, leafIndex, kept) =>
  let proof := proofOf sha256 (leaves numKeys) leafIndex
  let compact := compactProof leafIndex numKeys proof
  treeRootFromProof sha256 (leaves numKeys leafIndex) leafIndex proof ==
      some (treeRoot sha256 (leaves numKeys)) &&
    compact.length == kept &&
    expandProof sha256 leafIndex numKeys (flatten compact) == some proof &&
    expandProof sha256 leafIndex numKeys (flatten compact ++ [0]) == none &&
    expandProof sha256 leafIndex numKeys (flatten compact ++ (fill 0).bytes) == none &&
    (kept == 0 || expandProof sha256 leafIndex numKeys (flatten compact.dropLast) == none)

/-! `authorization.rs`, `messages_are_fixed_and_distinct` and
`an_authorization_is_good_through_its_expiry_slot`. -/

def registry : Registry :=
  { accountVersion := 1, bump := 255, wallet := fill 2, root := fill 3, createdSlot := 4,
    sequence := 5 }

#guard message (fill 1) registry 7 (.update (fill 6)) ==
  [32] ++ ascii "solana-pq-key-registry/v1/update" ++ (fill 1).bytes ++ (fill 2).bytes ++
    [4, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0] ++ [7, 0, 0, 0] ++ (fill 3).bytes ++
    (fill 6).bytes
#guard message (fill 1) registry 7 (.close (fill 6)) ==
  [31] ++ ascii "solana-pq-key-registry/v1/close" ++
    (message (fill 1) registry 7 (.update (fill 6))).drop 33

def authorization (expiry : UInt32) : Authorization :=
  { publicKey := [], signature := [], expiry }

#guard (authorization 3).expirySlot registry == 7
#guard !(authorization 3).isExpired registry 7
#guard (authorization 3).isExpired registry 8
#guard (authorization 1).expirySlot { registry with createdSlot := 0xffffffffffffffff } ==
  0xffffffffffffffff

/-! `instruction.rs`, `layout`: the sizes of the fixed-length data. -/

#guard publicKeyLen + signatureLen + 4 == 3736

end PqKeyRegistry.Vectors
