import PqKeyRegistry.KeySet

/-!
# Merkle commitment to the key set

Mirrors `interface/src/merkle.rs`:

```text
leaf      = H(tag(".../leaf") ‖ scheme_id:u16 ‖ H(pk))
node      = H(tag(".../node") ‖ left ‖ right)
empty     = [0; 32]
tree_root = the node at level 5
root      = H(tag(".../root") ‖ wallet:[32] ‖ key_set ‖ tree_root)
```

`H` is a parameter. `hashv(&[a, b, ..])` is `H (a ++ b ++ ..)`.
-/

namespace PqKeyRegistry

def leafTag : Bytes := ascii "solana-pq-key-registry/v1/leaf"
def nodeTag : Bytes := ascii "solana-pq-key-registry/v1/node"
def rootTag : Bytes := ascii "solana-pq-key-registry/v1/root"

/-- Value of an unused leaf. -/
def emptyLeaf : Hash := Bytes32.zero
/-- The all-zero root, which `Create` and `Update` reject. -/
def zeroRoot : Hash := Bytes32.zero

section Defs

variable (H : Bytes → Hash)

def publicKeyHash (publicKey : Bytes) : Hash := H publicKey

def leafHash (scheme : SchemeId) (pkHash : Hash) : Hash :=
  H (tagged leafTag ++ u16le scheme.toU16 ++ pkHash.bytes)

def nodeHash (left right : Hash) : Hash :=
  H (tagged nodeTag ++ left.bytes ++ right.bytes)

/-- The registered root of a tree: binds the wallet and the encoded key set. -/
def registeredRoot (wallet : Address) (keySet : EncodedKeySet) (treeRoot : Hash) : Hash :=
  H (tagged rootTag ++ wallet.bytes ++ keySet.bytes ++ treeRoot.bytes)

/-- The loop of `tree_root_from_proof`. -/
def foldPath (acc : Hash) (idx : Nat) : List Hash → Hash
  | [] => acc
  | sibling :: rest =>
    foldPath (if idx &&& 1 = 0 then nodeHash H acc sibling else nodeHash H sibling acc)
      (idx >>> 1) rest

/-- The tree root from a leaf, its index and its sibling path, or `none` if
`leafIndex` is not a leaf of the tree. `proof` is a `[Hash; TREE_HEIGHT]`. -/
def treeRootFromProof (leaf : Hash) (leafIndex : Nat) (proof : List Hash) : Option Hash :=
  if leafIndex ≥ numLeaves then none else some (foldPath H leaf leafIndex proof)

/-- For `levels` levels from one where the path is at node `idx` and a subtree
has `width` leaves: whether the sibling's subtree starts at or after leaf
`numKeys`.

The implementation multiplies with `saturating_mul`. That changes nothing:
`width` is at most 16, and where `(idx ^ 1) * width` saturates, both it and the
exact product are at least `numKeys`, which is a `usize`. -/
def emptySiblingsFrom (numKeys : Nat) : (levels idx width : Nat) → List Bool
  | 0, _, _ => []
  | levels + 1, idx, width =>
    decide ((idx ^^^ 1) * width ≥ numKeys) ::
      emptySiblingsFrom numKeys levels (idx >>> 1) (width * 2)

/-- For each level of the path of `leafIndex`, whether the sibling is the root
of a subtree of empty leaves, when keys take the first `numKeys` leaves. -/
def emptySiblings (leafIndex numKeys : Nat) : List Bool :=
  emptySiblingsFrom numKeys treeHeight leafIndex 1

/-- The siblings that are not flagged as roots of empty subtrees. -/
def dropEmpty : List Bool → List Hash → List Hash
  | false :: flags, sibling :: proof => sibling :: dropEmpty flags proof
  | true :: flags, _ :: proof => dropEmpty flags proof
  | _, _ => []

/-- The siblings of `proof` that `expandProof` cannot compute, from the leaf
upwards. -/
def compactProof (leafIndex numKeys : Nat) (proof : List Hash) : List Hash :=
  dropEmpty (emptySiblings leafIndex numKeys) proof

/-- The loop of `expand_proof`, with `emptyRoot` the root of a subtree of empty
leaves at the current level: `none` if `siblings` are too few or too many. -/
def fillEmpty (emptyRoot : Hash) : List Bool → List Hash → Option (List Hash)
  | [], [] => some []
  | [], _ :: _ => none
  | true :: flags, siblings =>
    (fillEmpty (nodeHash H emptyRoot emptyRoot) flags siblings).map (emptyRoot :: ·)
  | false :: _, [] => none
  | false :: flags, sibling :: siblings =>
    (fillEmpty (nodeHash H emptyRoot emptyRoot) flags siblings).map (sibling :: ·)

/-- `as_chunks::<32>()` with an empty remainder. -/
def chunks32 (bytes : Bytes) : Option (List Hash) :=
  if bytes = [] then some []
  else if h : bytes.length < 32 then none
  else (chunks32 (bytes.drop 32)).map (⟨bytes.take 32, by simp; omega⟩ :: ·)
termination_by bytes.length
decreasing_by simp; omega

/-- The proof of `leafIndex` whose siblings that are not roots of empty
subtrees are the 32-byte hashes of `compact`, or `none` if `compact` is not
exactly those. -/
def expandProof (leafIndex numKeys : Nat) (compact : Bytes) : Option (List Hash) :=
  (chunks32 compact).bind (fillEmpty H emptyLeaf (emptySiblings leafIndex numKeys))

/-- The check the patched runtime makes before accepting a key for `wallet`. -/
def verifyKey (root : Hash) (wallet : Address) (keySet : EncodedKeySet) (scheme : SchemeId)
    (pkHash : Hash) (proof : List Hash) : Bool :=
  match keySet.leafIndex scheme with
  | none => false
  | some leafIndex =>
    match treeRootFromProof H (leafHash H scheme pkHash) leafIndex proof with
    | none => false
    | some treeRoot => registeredRoot H wallet keySet treeRoot == root

end Defs

/-! ## Encodings are injective -/

theorem leafTag_length : leafTag.length = 30 := by decide
theorem nodeTag_length : nodeTag.length = 30 := by decide

section Binding

variable {H : Bytes → Hash} (cf : CollisionFree H)
include cf

/-- A leaf binds its scheme and its public key hash. -/
theorem leafHash_inj {s t : SchemeId} {p q : Hash} (h : leafHash H s p = leafHash H t q) :
    s = t ∧ p = q := by
  have h := cf _ _ h
  simp only [List.append_assoc] at h
  have h := (List.append_inj h rfl).2
  obtain ⟨h1, h2⟩ := List.append_inj h (by simp)
  exact ⟨SchemeId.toU16_inj (u16le_inj h1), Bytes32.eq_of_bytes h2⟩

/-- An inner node binds its two children. -/
theorem nodeHash_inj {a b c d : Hash} (h : nodeHash H a b = nodeHash H c d) : a = c ∧ b = d := by
  have h := cf _ _ h
  simp only [List.append_assoc] at h
  have h := (List.append_inj h rfl).2
  obtain ⟨h1, h2⟩ := List.append_inj h (by simp)
  exact ⟨Bytes32.eq_of_bytes h1, Bytes32.eq_of_bytes h2⟩

/-- A leaf is never an inner node. -/
theorem leafHash_ne_nodeHash (s : SchemeId) (p a b : Hash) : leafHash H s p ≠ nodeHash H a b := by
  intro h
  have h := cf _ _ h
  have := congrArg List.length h
  simp [tagged, leafTag_length, nodeTag_length] at this

/-- The registered root binds the wallet, the key set and the tree root. -/
theorem registeredRoot_inj {w w' : Address} {ks ks' : EncodedKeySet} {t t' : Hash}
    (h : registeredRoot H w ks t = registeredRoot H w' ks' t') : w = w' ∧ ks = ks' ∧ t = t' := by
  have h := cf _ _ h
  simp only [List.append_assoc] at h
  have h := (List.append_inj h rfl).2
  obtain ⟨h1, h2⟩ := List.append_inj h (by simp)
  obtain ⟨h3, h4⟩ := List.append_inj' h2 (by simp)
  exact ⟨Bytes32.eq_of_bytes h1, by cases ks; cases ks'; simp_all, Bytes32.eq_of_bytes h4⟩

/-- Two paths of the same length from the same leaf index to the same tree
root start at the same leaf and have the same siblings. -/
theorem foldPath_inj {a b : Hash} {idx : Nat} {p q : List Hash} (hl : p.length = q.length)
    (h : foldPath H a idx p = foldPath H b idx q) : a = b ∧ p = q := by
  induction p generalizing a b idx q with
  | nil =>
    cases q with
    | nil => exact ⟨h, rfl⟩
    | cons _ _ => simp at hl
  | cons s p ih =>
    cases q with
    | nil => simp at hl
    | cons t q =>
      simp only [foldPath] at h
      obtain ⟨hacc, hpq⟩ := ih (by simpa using hl) h
      split at hacc
      · obtain ⟨h1, h2⟩ := nodeHash_inj cf hacc
        exact ⟨h1, by rw [h2, hpq]⟩
      · obtain ⟨h1, h2⟩ := nodeHash_inj cf hacc
        exact ⟨h2, by rw [h1, hpq]⟩

omit cf in
/-- What `verifyKey` checks. -/
theorem verifyKey_iff {root : Hash} {w : Address} {ks : EncodedKeySet} {s : SchemeId} {p : Hash}
    {proof : List Hash} :
    verifyKey H root w ks s p proof = true ↔
      ∃ i, ks.leafIndex s = some i ∧ i < numLeaves ∧
        registeredRoot H w ks (foldPath H (leafHash H s p) i proof) = root := by
  unfold verifyKey treeRootFromProof
  cases ks.leafIndex s with
  | none => simp
  | some i =>
    by_cases hi : i ≥ numLeaves
    · simp [hi]; omega
    · simp [hi]; omega

/-- A registered root is good for one wallet and one key set, and holds one
key per scheme: two keys that `verifyKey` accepts for the same root and scheme
are the same, and so are the wallets, the key sets and the proofs. -/
theorem verifyKey_unique {root : Hash} {w w' : Address} {ks ks' : EncodedKeySet} {s : SchemeId}
    {p p' : Hash} {proof proof' : List Hash} (hl : proof.length = proof'.length)
    (h : verifyKey H root w ks s p proof = true) (h' : verifyKey H root w' ks' s p' proof' = true) :
    w = w' ∧ ks = ks' ∧ p = p' ∧ proof = proof' := by
  obtain ⟨i, hi, _, h⟩ := verifyKey_iff.mp h
  obtain ⟨i', hi', _, h'⟩ := verifyKey_iff.mp h'
  obtain ⟨hw, hks, ht⟩ := registeredRoot_inj cf (h.trans h'.symm)
  subst hks
  rw [hi] at hi'
  cases hi'
  obtain ⟨hleaf, hproof⟩ := foldPath_inj cf hl ht
  exact ⟨hw, rfl, (leafHash_inj cf hleaf).2, hproof⟩

/-- Under one registered root, a scheme has one public key. -/
theorem verifyKey_publicKey_unique {root : Hash} {w : Address} {ks : EncodedKeySet} {s : SchemeId}
    {p p' : Bytes} {proof proof' : List Hash} (hl : proof.length = proof'.length)
    (h : verifyKey H root w ks s (publicKeyHash H p) proof = true)
    (h' : verifyKey H root w ks s (publicKeyHash H p') proof' = true) : p = p' :=
  cf _ _ (verifyKey_unique cf hl h h').2.2.1

end Binding

/-! ## Compact proofs -/

section Compact

variable (H : Bytes → Hash)

/-- The empty-subtree siblings of `proof` are the ones `fillEmpty` computes. -/
def EmptyAgree (emptyRoot : Hash) : List Bool → List Hash → Prop
  | [], [] => True
  | true :: flags, s :: proof =>
    s = emptyRoot ∧ EmptyAgree (nodeHash H emptyRoot emptyRoot) flags proof
  | false :: flags, _ :: proof => EmptyAgree (nodeHash H emptyRoot emptyRoot) flags proof
  | _, _ => False

/-- Filling in the empty-subtree siblings that were dropped gives the proof
back. -/
theorem fillEmpty_dropEmpty {e : Hash} {flags : List Bool} {proof : List Hash}
    (h : EmptyAgree H e flags proof) : fillEmpty H e flags (dropEmpty flags proof) = some proof := by
  induction flags generalizing e proof with
  | nil =>
    cases proof with
    | nil => rfl
    | cons _ _ => simp [EmptyAgree] at h
  | cons f flags ih =>
    cases proof with
    | nil => cases f <;> simp [EmptyAgree] at h
    | cons s proof =>
      cases f with
      | true =>
        obtain ⟨hs, h⟩ := h
        simp [dropEmpty, fillEmpty, ih h, hs]
      | false => simp [dropEmpty, fillEmpty, ih h]

/-- What `fillEmpty` returns has one sibling per level, agrees with the empty
subtrees, and compacts back to its input. -/
theorem fillEmpty_some {e : Hash} {flags : List Bool} {siblings proof : List Hash}
    (h : fillEmpty H e flags siblings = some proof) :
    proof.length = flags.length ∧ EmptyAgree H e flags proof ∧ dropEmpty flags proof = siblings := by
  induction flags generalizing e siblings proof with
  | nil =>
    cases siblings with
    | nil => cases h; simp [EmptyAgree, dropEmpty]
    | cons _ _ => simp [fillEmpty] at h
  | cons f flags ih =>
    cases f with
    | true =>
      simp only [fillEmpty, Option.map_eq_some_iff] at h
      obtain ⟨rest, hrest, rfl⟩ := h
      obtain ⟨h1, h2, h3⟩ := ih hrest
      exact ⟨by simp [h1], ⟨rfl, h2⟩, by simpa [dropEmpty] using h3⟩
    | false =>
      cases siblings with
      | nil => simp [fillEmpty] at h
      | cons s siblings =>
        simp only [fillEmpty, Option.map_eq_some_iff] at h
        obtain ⟨rest, hrest, rfl⟩ := h
        obtain ⟨h1, h2, h3⟩ := ih hrest
        exact ⟨by simp [h1], h2, by simp [dropEmpty, h3]⟩

theorem emptySiblingsFrom_length (numKeys levels idx width : Nat) :
    (emptySiblingsFrom numKeys levels idx width).length = levels := by
  induction levels generalizing idx width with
  | zero => rfl
  | succ n ih => simp [emptySiblingsFrom, ih]

/-- The bytes of a compact proof. -/
def flatten (hashes : List Hash) : Bytes := hashes.flatMap (·.bytes)

theorem chunks32_flatten (hashes : List Hash) : chunks32 (flatten hashes) = some hashes := by
  induction hashes with
  | nil => rw [chunks32]; simp [flatten]
  | cons h hs ih =>
    have hne : flatten (h :: hs) ≠ [] := by
      intro he
      have := congrArg List.length he
      simp [flatten] at this
    have hlen : ¬ (flatten (h :: hs)).length < 32 := by simp [flatten]
    have htake : (flatten (h :: hs)).take 32 = h.bytes := by
      simp only [flatten, List.flatMap_cons]
      rw [← h.size, List.take_left]
    have hdrop : (flatten (h :: hs)).drop 32 = flatten hs := by
      simp only [flatten, List.flatMap_cons]
      rw [← h.size, List.drop_left]
    rw [chunks32]
    simp only [hne, hlen, ↓reduceIte, ↓reduceDIte, hdrop, ih, Option.map_some, htake]

theorem chunks32_some {bytes : Bytes} {hashes : List Hash} (h : chunks32 bytes = some hashes) :
    bytes = flatten hashes := by
  induction hashes generalizing bytes with
  | nil =>
    rw [chunks32] at h
    split at h
    · simp_all [flatten]
    · split at h
      · cases h
      · simp at h
  | cons x xs ih =>
    rw [chunks32] at h
    split at h
    · cases h
    · split at h
      · cases h
      · simp only [Option.map_eq_some_iff, List.cons.injEq] at h
        obtain ⟨rest, hrest, hx, rfl⟩ := h
        have := ih hrest
        rw [← List.take_append_drop 32 bytes, this, ← hx]
        simp [flatten]

/-- An expanded proof has a sibling for every level. -/
theorem expandProof_length {leafIndex numKeys : Nat} {compact : Bytes} {proof : List Hash}
    (h : expandProof H leafIndex numKeys compact = some proof) : proof.length = treeHeight := by
  simp only [expandProof, Option.bind_eq_some_iff] at h
  obtain ⟨siblings, _, h⟩ := h
  rw [(fillEmpty_some H h).1, emptySiblings, emptySiblingsFrom_length]

/-- A proof has one compact form: `expandProof` accepts nothing else. -/
theorem expandProof_some {leafIndex numKeys : Nat} {compact : Bytes} {proof : List Hash}
    (h : expandProof H leafIndex numKeys compact = some proof) :
    compact = flatten (compactProof leafIndex numKeys proof) := by
  simp only [expandProof, Option.bind_eq_some_iff] at h
  obtain ⟨siblings, hc, h⟩ := h
  rw [chunks32_some hc, compactProof, (fillEmpty_some H h).2.2]

/-- Expanding the compact form of a proof whose siblings at empty subtrees are
the roots of empty subtrees gives the proof back. -/
theorem expandProof_compactProof {leafIndex numKeys : Nat} {proof : List Hash}
    (h : EmptyAgree H emptyLeaf (emptySiblings leafIndex numKeys) proof) :
    expandProof H leafIndex numKeys (flatten (compactProof leafIndex numKeys proof)) = some proof := by
  simp [expandProof, chunks32_flatten, compactProof, fillEmpty_dropEmpty H h]

end Compact

end PqKeyRegistry
