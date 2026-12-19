import PqKeyRegistry.Tree

/-!
# Authorization of `Update` and `Close`

Mirrors `interface/src/authorization.rs` and `interface/src/state.rs`:

```text
Update: M = tag(".../update") ‖ program_id ‖ wallet ‖ created_slot:u64 ‖ sequence:u64
            ‖ expiry:u32 ‖ root ‖ new_root
Close:  M = tag(".../close")  ‖ program_id ‖ wallet ‖ created_slot:u64 ‖ sequence:u64
            ‖ expiry:u32 ‖ root ‖ destination
```
-/

namespace PqKeyRegistry

def updateTag : Bytes := ascii "solana-pq-key-registry/v1/update"
def closeTag : Bytes := ascii "solana-pq-key-registry/v1/close"

/-- `ACCOUNT_VERSION`. -/
def accountVersion : UInt8 := 1

/-- The contents of a registry account. -/
structure Registry where
  accountVersion : UInt8
  bump : UInt8
  wallet : Address
  root : Hash
  /-- The slot `Create` ran in. -/
  createdSlot : UInt64
  /-- The number of `Update`s since `Create`. -/
  sequence : UInt64
  deriving DecidableEq

/-- What `Update` and `Close` carry to authorize them. -/
structure Authorization where
  publicKey : Bytes
  signature : Bytes
  /-- The last slot the instruction may run in, as slots after the registry's
  `createdSlot`. -/
  expiry : UInt32

/-- What an authorization is for. -/
inductive Action
  | update (newRoot : Hash)
  | close (destination : Address)

namespace Action

def tag : Action → Bytes
  | update _ => updateTag
  | close _ => closeTag

def argument : Action → Bytes32
  | update newRoot => newRoot
  | close destination => destination

end Action

namespace Authorization

/-- The last slot the authorization can be used in:
`created_slot.saturating_add(expiry)`. -/
def expirySlot (a : Authorization) (registry : Registry) : Nat :=
  min (registry.createdSlot.toNat + a.expiry.toNat) (2 ^ 64 - 1)

/-- Whether the authorization can no longer be used for `registry` in `slot`. -/
def isExpired (a : Authorization) (registry : Registry) (slot : UInt64) : Bool :=
  decide (a.expirySlot registry < slot.toNat)

/-- Whether `publicKey` is the ML-DSA-44 key of the root registered in
`registry`, whose key set is `keySet`, as the compact proof `proof` of its
leaf shows. -/
def keyIsRegistered (H : Bytes → Hash) (a : Authorization) (registry : Registry)
    (keySet : EncodedKeySet) (proof : Bytes) : Bool :=
  match expandProof H 0 keySet.len proof with
  | none => false
  | some proof =>
    verifyKey H registry.root registry.wallet keySet .mlDsa44 (publicKeyHash H a.publicKey) proof

end Authorization

/-- The message that authorizes `action` on `registry`: `update_message` and
`close_message`, with their parts concatenated. -/
def message (programId : Address) (registry : Registry) (expiry : UInt32) (action : Action) :
    Bytes :=
  tagged action.tag ++ programId.bytes ++ registry.wallet.bytes ++ u64le registry.createdSlot ++
    u64le registry.sequence ++ u32le expiry ++ registry.root.bytes ++ action.argument.bytes

theorem updateTag_length : updateTag.length = 32 := by decide
theorem closeTag_length : closeTag.length = 31 := by decide

/-- A message fits the buffer `check_signature` copies it into
(`MESSAGE_MAX_LEN`), so the copy never fails. -/
theorem message_length_le (programId : Address) (registry : Registry) (expiry : UInt32)
    (action : Action) : (message programId registry expiry action).length ≤ 1 + 32 + 4 * 32 + 2 * 8 + 4 := by
  cases action <;> simp [message, tagged, Action.tag, updateTag_length, closeTag_length]

/-- The message names everything the instruction does: the program, the
wallet, the state of the registry, the expiry, and the new root or the
destination. A message for `Update` is never one for `Close`. -/
theorem message_inj {p p' : Address} {r r' : Registry} {e e' : UInt32} {a a' : Action}
    (h : message p r e a = message p' r' e' a') :
    p = p' ∧ r.wallet = r'.wallet ∧ r.createdSlot = r'.createdSlot ∧ r.sequence = r'.sequence ∧
      e = e' ∧ r.root = r'.root ∧ a = a' := by
  have htag : a.tag = a'.tag := by
    have hne : UInt8.ofNat updateTag.length ≠ UInt8.ofNat closeTag.length := by decide
    cases a <;> cases a' <;> first
      | rfl
      | (simp only [message, tagged, Action.tag, List.cons_append, List.cons.injEq] at h
         first | exact absurd h.1 hne | exact absurd h.1.symm hne)
  simp only [message, List.append_assoc, htag] at h
  have h := (List.append_inj h rfl).2
  obtain ⟨h1, h⟩ := List.append_inj h (by simp)
  obtain ⟨h2, h⟩ := List.append_inj h (by simp)
  obtain ⟨h3, h⟩ := List.append_inj h (by simp)
  obtain ⟨h4, h⟩ := List.append_inj h (by simp)
  obtain ⟨h5, h⟩ := List.append_inj h (by simp)
  obtain ⟨h6, h7⟩ := List.append_inj h (by simp)
  refine ⟨Bytes32.eq_of_bytes h1, Bytes32.eq_of_bytes h2, u64le_inj h3, u64le_inj h4,
    u32le_inj h5, Bytes32.eq_of_bytes h6, ?_⟩
  have h7 := Bytes32.eq_of_bytes h7
  cases a <;> cases a' <;> simp_all [Action.tag, Action.argument] <;> exact absurd htag (by decide)

section

variable {H : Bytes → Hash}

/-- A registered root has one authorizing key: two public keys that
`keyIsRegistered` accepts for the same registry are the same. -/
theorem keyIsRegistered_unique (cf : CollisionFree H) {a a' : Authorization} {registry : Registry}
    {keySet keySet' : EncodedKeySet} {proof proof' : Bytes}
    (h : a.keyIsRegistered H registry keySet proof = true)
    (h' : a'.keyIsRegistered H registry keySet' proof' = true) : a.publicKey = a'.publicKey := by
  unfold Authorization.keyIsRegistered at h h'
  split at h
  · cases h
  · rename_i p hp
    split at h'
    · cases h'
    · rename_i p' hp'
      have hl : p.length = p'.length := by
        rw [expandProof_length H hp, expandProof_length H hp']
      exact cf _ _ (verifyKey_unique cf hl h h').2.2.1

/-- Every root a client registers can authorize: the ML-DSA-44 key of the key
set, with the compact proof of leaf 0, is accepted. -/
theorem keyIsRegistered_keyRoot {a : Authorization} {registry : Registry} {keySet : EncodedKeySet}
    (hc : keySet.Canonical) (pkHash : Nat → Hash)
    (hroot : registry.root = keyRoot H registry.wallet keySet pkHash)
    (hkey : pkHash 0 = publicKeyHash H a.publicKey) :
    a.keyIsRegistered H registry keySet
      (flatten (compactProof 0 keySet.len (proofOf H (keyLeaves H keySet pkHash) 0))) = true := by
  unfold Authorization.keyIsRegistered
  rw [expandProof_proofOf (keyLeaves_empty hc pkHash) 0, hroot, ← hkey]
  exact verifyKey_keyRoot _ _ _ hc.leafIndex_mlDsa44 (by decide)

end

end PqKeyRegistry
