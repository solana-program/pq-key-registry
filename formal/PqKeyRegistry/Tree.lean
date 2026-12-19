import PqKeyRegistry.Merkle

/-!
# The key tree

The tree of `docs/PROTOCOL.md`, section "Key tree", built from all its leaves,
and what the proofs of `Merkle.lean` mean for it: the proof of a leaf leads to
the tree root (completeness), nothing but a leaf of the tree has a proof
(soundness), and a compact proof stands for the full one.
-/

namespace PqKeyRegistry

theorem xor_one (j : Nat) : j ^^^ 1 = if j % 2 = 0 then j + 1 else j - 1 := by
  apply Nat.eq_of_testBit_eq
  intro i
  cases i with
  | zero => split <;> simp [Nat.testBit_zero] <;> omega
  | succ i =>
    rw [Nat.testBit_xor, Nat.testBit_succ, Nat.testBit_succ, Nat.testBit_succ]
    have h1 : (1 / 2 : Nat) = 0 := by decide
    rw [h1, Nat.zero_testBit, Bool.xor_false]
    split <;> congr 1 <;> omega

theorem shiftRight_one (j : Nat) : j >>> 1 = j / 2 := by simp [Nat.shiftRight_eq_div_pow]

section

variable (H : Bytes → Hash)

/-- Node `j` of level `level` of the tree with the given leaves. Level 0 is
the leaves. -/
def node (leaves : Nat → Hash) : (level j : Nat) → Hash
  | 0, j => leaves j
  | level + 1, j => nodeHash H (node leaves level (2 * j)) (node leaves level (2 * j + 1))

def treeRoot (leaves : Nat → Hash) : Hash := node H leaves treeHeight 0

/-- The siblings on the path that starts at node `j` of level `level` and
goes up `levels` levels. -/
def pathFrom (leaves : Nat → Hash) : (levels level j : Nat) → List Hash
  | 0, _, _ => []
  | levels + 1, level, j =>
    node H leaves level (j ^^^ 1) :: pathFrom leaves levels (level + 1) (j >>> 1)

/-- The Merkle proof of leaf `leafIndex`. -/
def proofOf (leaves : Nat → Hash) (leafIndex : Nat) : List Hash :=
  pathFrom H leaves treeHeight 0 leafIndex

/-- The root of a subtree of empty leaves at `level`. -/
def emptyRoot : (level : Nat) → Hash
  | 0 => emptyLeaf
  | level + 1 => nodeHash H (emptyRoot level) (emptyRoot level)

variable {H}

theorem pathFrom_length (leaves : Nat → Hash) (levels level j : Nat) :
    (pathFrom H leaves levels level j).length = levels := by
  induction levels generalizing level j with
  | zero => rfl
  | succ n ih => simp [pathFrom, ih]

theorem foldPath_pathFrom (leaves : Nat → Hash) (levels level j : Nat) :
    foldPath H (node H leaves level j) j (pathFrom H leaves levels level j) =
      node H leaves (level + levels) (j / 2 ^ levels) := by
  induction levels generalizing level j with
  | zero => simp [pathFrom, foldPath]
  | succ n ih =>
    have hstep : (if j &&& 1 = 0 then nodeHash H (node H leaves level j) (node H leaves level (j ^^^ 1))
        else nodeHash H (node H leaves level (j ^^^ 1)) (node H leaves level j)) =
        node H leaves (level + 1) (j >>> 1) := by
      rw [Nat.and_one_is_mod, xor_one, shiftRight_one]
      simp only [node]
      split
      · congr 2 <;> omega
      · congr 2 <;> omega
    simp only [pathFrom, foldPath, hstep, ih, shiftRight_one]
    rw [Nat.div_div_eq_div_mul, ← Nat.pow_succ']
    congr 1
    omega

/-- Completeness: the proof of a leaf of the tree leads to the tree root. -/
theorem treeRootFromProof_proofOf (leaves : Nat → Hash) {i : Nat} (hi : i < numLeaves) :
    treeRootFromProof H (leaves i) i (proofOf H leaves i) = some (treeRoot H leaves) := by
  have h := foldPath_pathFrom (H := H) leaves treeHeight 0 i
  have hdiv : i / 2 ^ treeHeight = 0 := Nat.div_eq_of_lt hi
  simp only [node, hdiv, Nat.zero_add] at h
  simp [treeRootFromProof, Nat.not_le.mpr hi, proofOf, treeRoot, h]

/-- Soundness: only the leaf of the tree at `i` has a proof for index `i`, and
that proof is the one the tree gives. -/
theorem treeRootFromProof_sound (cf : CollisionFree H) (leaves : Nat → Hash) {i : Nat}
    {leaf : Hash} {proof : List Hash} (hl : proof.length = treeHeight)
    (h : treeRootFromProof H leaf i proof = some (treeRoot H leaves)) :
    leaf = leaves i ∧ proof = proofOf H leaves i := by
  unfold treeRootFromProof at h
  split at h
  · cases h
  · rename_i hi
    have hc := treeRootFromProof_proofOf (H := H) leaves (Nat.not_le.mp hi)
    simp only [treeRootFromProof, hi, ↓reduceIte] at hc
    exact foldPath_inj cf (by rw [hl, proofOf, pathFrom_length]) ((Option.some.inj h).trans (Option.some.inj hc).symm)

/-- A subtree all of whose leaves are empty has the root `emptyRoot`. -/
theorem node_empty {leaves : Nat → Hash} {numKeys : Nat}
    (hempty : ∀ j, numKeys ≤ j → leaves j = emptyLeaf) {level j : Nat}
    (h : numKeys ≤ j * 2 ^ level) : node H leaves level j = emptyRoot H level := by
  induction level generalizing j with
  | zero => exact hempty j (by simpa using h)
  | succ n ih =>
    rw [Nat.pow_succ] at h
    have hleft : 2 * j * 2 ^ n = j * (2 ^ n * 2) := by ac_rfl
    have hright : (2 * j + 1) * 2 ^ n = j * (2 ^ n * 2) + 2 ^ n := by
      rw [Nat.add_mul, Nat.one_mul, hleft]
    simp only [node, emptyRoot]
    rw [ih (j := 2 * j) (by rw [hleft]; exact h),
      ih (j := 2 * j + 1) (by rw [hright]; exact Nat.le_trans h (Nat.le_add_right _ _))]

/-- When keys take the first `numKeys` leaves, the siblings that
`emptySiblings` flags are roots of empty subtrees. -/
theorem emptyAgree_pathFrom {leaves : Nat → Hash} {numKeys : Nat}
    (hempty : ∀ j, numKeys ≤ j → leaves j = emptyLeaf) (levels level j : Nat) :
    EmptyAgree H (emptyRoot H level) (emptySiblingsFrom numKeys levels j (2 ^ level))
      (pathFrom H leaves levels level j) := by
  induction levels generalizing level j with
  | zero => simp [emptySiblingsFrom, pathFrom, EmptyAgree]
  | succ n ih =>
    have ih := ih (level + 1) (j >>> 1)
    rw [Nat.pow_succ] at ih
    simp only [emptySiblingsFrom, pathFrom]
    by_cases hflag : numKeys ≤ (j ^^^ 1) * 2 ^ level
    · simp only [ge_iff_le, hflag, decide_true, EmptyAgree]
      exact ⟨node_empty hempty hflag, ih⟩
    · simp only [ge_iff_le, hflag, decide_false, EmptyAgree]
      exact ih

/-- A compact proof stands for the full proof: when keys take the first
`numKeys` leaves, expanding the compact form of the proof of a leaf gives the
proof back. -/
theorem expandProof_proofOf {leaves : Nat → Hash} {numKeys : Nat}
    (hempty : ∀ j, numKeys ≤ j → leaves j = emptyLeaf) (i : Nat) :
    expandProof H i numKeys (flatten (compactProof i numKeys (proofOf H leaves i))) =
      some (proofOf H leaves i) :=
  expandProof_compactProof H (emptyAgree_pathFrom (H := H) hempty treeHeight 0 i)

/-! ## The tree of a key set -/

variable (H) in
/-- The leaves of the tree of `keySet`, whose key at leaf `j` has the public
key hash `pkHash j`: keys take the first leaves, in the order of the key set,
and every other leaf is empty. -/
def keyLeaves (keySet : EncodedKeySet) (pkHash : Nat → Hash) (j : Nat) : Hash :=
  match keySet.schemes[j]? with
  | some scheme => leafHash H scheme (pkHash j)
  | none => emptyLeaf

variable (H) in
/-- The root a client registers for `wallet`, `keySet` and its public keys. -/
def keyRoot (wallet : Address) (keySet : EncodedKeySet) (pkHash : Nat → Hash) : Hash :=
  registeredRoot H wallet keySet (treeRoot H (keyLeaves H keySet pkHash))

/-- Every key of a key set can spend: `verifyKey` accepts it with the proof of
its leaf. -/
theorem verifyKey_keyRoot (wallet : Address) (keySet : EncodedKeySet) (pkHash : Nat → Hash)
    {scheme : SchemeId} {i : Nat} (hi : keySet.leafIndex scheme = some i) (hlt : i < numLeaves) :
    verifyKey H (keyRoot H wallet keySet pkHash) wallet keySet scheme (pkHash i)
      (proofOf H (keyLeaves H keySet pkHash) i) = true := by
  refine verifyKey_iff.mpr ⟨i, hi, hlt, ?_⟩
  have hleaf : keyLeaves H keySet pkHash i = leafHash H scheme (pkHash i) := by
    simp [keyLeaves, position_get hi]
  have h := treeRootFromProof_proofOf (H := H) (keyLeaves H keySet pkHash) hlt
  simp only [treeRootFromProof, Nat.not_le.mpr hlt, ↓reduceIte, Option.some.injEq, hleaf] at h
  rw [h, keyRoot]

/-- The leaves after the keys are empty. -/
theorem keyLeaves_empty {keySet : EncodedKeySet} (hc : keySet.Canonical) (pkHash : Nat → Hash)
    (j : Nat) (hj : keySet.len ≤ j) : keyLeaves H keySet pkHash j = emptyLeaf := by
  have : keySet.schemes[j]? = none := by
    rw [List.getElem?_eq_none_iff, hc.schemes_length]; exact hj
  simp [keyLeaves, this]

end

end PqKeyRegistry
