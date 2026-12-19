import PqKeyRegistry.Program

/-!
# What an instruction does

`Transition` says what a successful instruction requires and changes, with no
reference to how the program checks it. `processInstruction_sound` shows that
the program does nothing else.
-/

namespace PqKeyRegistry

/-- What authorizes `action` on `reg` in `slot`. -/
structure Authorized (env : Env) (reg : Registry) (authorization : Authorization) (action : Action)
    (slot : UInt64) : Prop where
  /-- The authorization has not expired. -/
  notExpired : slot.toNat ≤ reg.createdSlot.toNat + authorization.expiry.toNat
  /-- Its key is the ML-DSA-44 key of the registered root. -/
  key : ∃ keySet proof,
    keySet.Canonical ∧ authorization.keyIsRegistered env.H reg keySet proof = true
  /-- Its signature is the key's signature of the message for exactly this
  registry state and action. -/
  signature : env.mlDsaVerify authorization.publicKey
    (message env.programId reg authorization.expiry action) authorization.signature = true

/-- What a successful instruction was. -/
inductive Event
  | create (wallet : Address) (root : Hash)
  /-- An `Update` or `Close` of the registry that held `registry`. -/
  | authorized (registry : Registry) (authorization : Authorization) (action : Action)

/-- The wallet whose ed25519 signature the instruction needed. -/
def Event.wallet : Event → Address
  | create wallet _ => wallet
  | authorized registry _ _ => registry.wallet

/-- The accounts after a successful instruction in `slot`. -/
inductive Transition (env : Env) (slot : UInt64) (accounts : Accounts) : Event → Accounts → Prop
  /-- `Create` stores a non-zero root in the empty account at the wallet's
  PDA, with the current slot and a sequence number of 0. -/
  | create (wallet address : Address) (bump : UInt8) (root : Hash)
      (hpda : env.findPda wallet = some (address, bump))
      (howner : (accounts address).owner = env.systemProgram)
      (hdata : (accounts address).data = .empty)
      (hroot : root ≠ zeroRoot)
      (hrent : env.rentMinimum ≤ (accounts address).lamports) :
      Transition env slot accounts (.create wallet root)
        (accounts.set address
          { accounts address with
            owner := env.programId
            data := .registry
              { accountVersion, bump, wallet, root, createdSlot := slot, sequence := 0 } })
  /-- `Update` replaces the root of an authorized registry and increments
  its sequence number. -/
  | update (address : Address) (reg : Registry) (authorization : Authorization) (newRoot : Hash)
      (howner : (accounts address).owner = env.programId)
      (hdata : (accounts address).data = .registry reg)
      (hversion : reg.accountVersion = accountVersion)
      (hroot : newRoot ≠ zeroRoot)
      (hauth : Authorized env reg authorization (.update newRoot) slot)
      (hseq : reg.sequence.toNat + 1 < 2 ^ 64) :
      Transition env slot accounts (.authorized reg authorization (.update newRoot))
        (accounts.set address
          { accounts address with
            data := .registry { reg with sequence := reg.sequence + 1, root := newRoot } })
  /-- `Close` empties an authorized registry created in an earlier slot and
  moves its lamports to the destination. -/
  | close (address destination : Address) (reg : Registry) (authorization : Authorization)
      (howner : (accounts address).owner = env.programId)
      (hdata : (accounts address).data = .registry reg)
      (hversion : reg.accountVersion = accountVersion)
      (hslot : reg.createdSlot < slot)
      (hauth : Authorized env reg authorization (.close destination) slot)
      (hdest : destination ≠ address)
      (hsum : (accounts destination).lamports + (accounts address).lamports < 2 ^ 64) :
      Transition env slot accounts (.authorized reg authorization (.close destination))
        ((accounts.set destination
          { accounts destination with
            lamports := (accounts destination).lamports + (accounts address).lamports }).set
          address { lamports := 0, owner := env.systemProgram, data := .empty })

section

variable {env : Env}

theorem checkRegistryAccount_ok {accounts : Accounts} {wallet registry : AccountMeta} {u : Unit}
    (h : checkRegistryAccount env accounts wallet registry = .ok u) :
    wallet.isSigner = true ∧ (accounts registry.address).owner = env.programId := by
  simp [checkRegistryAccount] at h
  exact ⟨h.1, h.2.2⟩

theorem load_ok {accounts : Accounts} {wallet registry : AccountMeta} {reg : Registry}
    (h : load env accounts wallet registry = .ok reg) :
    (accounts registry.address).data = .registry reg ∧ reg.accountVersion = accountVersion ∧
      reg.wallet = wallet.address := by
  unfold load at h
  split at h
  · rename_i reg' hdata
    simp only [bind_ok, require_ok, pure_ok, beq_iff_eq] at h
    obtain ⟨_, hv, _, hw, _, _, rfl⟩ := h
    exact ⟨hdata, hv, hw⟩
  · cases h

theorem authorized_of_checks {reg : Registry} {authorization : Authorization} {action : Action}
    {slot : UInt64} {keySetAndProof : Bytes} {u : Unit}
    (hexpiry : checkExpiry reg authorization slot = .ok u)
    (hkey : checkKey env reg authorization keySetAndProof = .ok u)
    (hsig : checkSignature env authorization
      (message env.programId reg authorization.expiry action) = .ok u) :
    Authorized env reg authorization action slot := by
  refine ⟨?_, ?_, by simpa [checkSignature] using hsig⟩
  · simp only [checkExpiry, Authorization.isExpired, require_ok, Bool.not_eq_true'] at hexpiry
    have hexpiry := of_decide_eq_false hexpiry
    unfold Authorization.expirySlot at hexpiry
    have := slot.toNat_lt
    omega
  · unfold checkKey at hkey
    split at hkey
    · cases hkey
    · rename_i keySet proof hsplit
      exact ⟨keySet, proof, (splitPrefix_ok hsplit).2, by simpa using hkey⟩

theorem processCreate_sound {ctx : Ctx} {accounts accounts' : Accounts} {metas : List AccountMeta}
    {root : Hash} (h : processCreate env ctx accounts metas root = .ok accounts') :
    ∃ wallet rest, metas = wallet :: rest ∧ wallet.isSigner = true ∧
      Transition env ctx.slot accounts (.create wallet.address root) accounts' := by
  unfold processCreate at h
  split at h
  · rename_i wallet registry systemProgram rest
    simp only [bind_ok, require_ok] at h
    obtain ⟨_, hsigner, _, _, _, hroot, _, _, h⟩ := h
    split at h
    · cases h
    · rename_i expected bump hpda
      simp only [bind_ok, require_ok, pure_ok, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h
      obtain ⟨_, haddr, _, ⟨howner, hdata⟩, _, hrent, rfl⟩ := h
      refine ⟨wallet, _, rfl, hsigner, ?_⟩
      rw [haddr] at howner hdata hrent ⊢
      exact .create wallet.address expected bump root hpda howner hdata (by simpa using hroot) hrent
  · cases h

theorem processUpdate_sound {ctx : Ctx} {accounts accounts' : Accounts} {metas : List AccountMeta}
    {newRoot : Hash} {authorization : Authorization} {keySetAndProof : Bytes}
    (h : processUpdate env ctx accounts metas newRoot authorization keySetAndProof = .ok accounts') :
    ∃ wallet rest reg, metas = wallet :: rest ∧ wallet.isSigner = true ∧
      reg.wallet = wallet.address ∧
      Transition env ctx.slot accounts (.authorized reg authorization (.update newRoot))
        accounts' := by
  unfold processUpdate at h
  split at h
  · rename_i wallet registry rest
    simp only [bind_ok, require_ok, pure_ok, decide_eq_true_eq] at h
    obtain ⟨_, hcheck, reg, hload, _, hroot, _, hexpiry, _, hkey, _, hsig, _, hseq, rfl⟩ := h
    obtain ⟨hsigner, howner⟩ := checkRegistryAccount_ok hcheck
    obtain ⟨hdata, hversion, hwallet⟩ := load_ok hload
    exact ⟨wallet, _, reg, rfl, hsigner, hwallet,
      .update registry.address reg authorization newRoot howner hdata hversion
        (by simpa using hroot) (authorized_of_checks hexpiry hkey hsig) hseq⟩
  · cases h

theorem processClose_sound {ctx : Ctx} {accounts accounts' : Accounts} {metas : List AccountMeta}
    {authorization : Authorization} {keySetAndProof : Bytes}
    (h : processClose env ctx accounts metas authorization keySetAndProof = .ok accounts') :
    ∃ wallet rest reg destination, metas = wallet :: rest ∧ wallet.isSigner = true ∧
      reg.wallet = wallet.address ∧
      Transition env ctx.slot accounts (.authorized reg authorization (.close destination))
        accounts' := by
  unfold processClose at h
  split at h
  · rename_i wallet registry destination rest
    simp only [bind_ok, require_ok, pure_ok, decide_eq_true_eq] at h
    obtain ⟨_, hcheck, reg, hload, _, hslot, _, hexpiry, _, hkey, _, hsig, _, _, _, hdest, _,
      hsum, rfl⟩ := h
    obtain ⟨hsigner, howner⟩ := checkRegistryAccount_ok hcheck
    obtain ⟨hdata, hversion, hwallet⟩ := load_ok hload
    exact ⟨wallet, _, reg, destination.address, rfl, hsigner, hwallet,
      .close registry.address destination.address reg authorization howner hdata hversion hslot
        (authorized_of_checks hexpiry hkey hsig) (by simpa using hdest) hsum⟩
  · cases h

/-- The program refines the specification: a successful instruction is an
instruction of the transaction itself, signed by the wallet, and changes the
accounts as `Transition` says. -/
theorem processInstruction_sound {ctx : Ctx} {accounts accounts' : Accounts}
    {metas : List AccountMeta} {data : Bytes}
    (h : processInstruction env ctx accounts metas data = .ok accounts') :
    ctx.stackHeight = 1 ∧
      ∃ event wallet rest, metas = wallet :: rest ∧ wallet.isSigner = true ∧
        wallet.address = event.wallet ∧ Transition env ctx.slot accounts event accounts' := by
  unfold processInstruction at h
  simp only [bind_ok, require_ok, beq_iff_eq] at h
  obtain ⟨_, hheight, h⟩ := h
  refine ⟨hheight, ?_⟩
  split at h
  · cases h
  · split at h
    · split at h
      · cases h
      · obtain ⟨wallet, rest, hm, hs, ht⟩ := processCreate_sound h
        exact ⟨_, wallet, rest, hm, hs, rfl, ht⟩
    · split at h
      · split at h
        · cases h
        · split at h
          · cases h
          · obtain ⟨wallet, rest, reg, hm, hs, hw, ht⟩ := processUpdate_sound h
            exact ⟨.authorized reg _ _, wallet, rest, hm, hs, hw.symm, ht⟩
      · split at h
        · split at h
          · cases h
          · obtain ⟨wallet, rest, reg, destination, hm, hs, hw, ht⟩ := processClose_sound h
            exact ⟨.authorized reg _ _, wallet, rest, hm, hs, hw.symm, ht⟩
        · cases h

end

end PqKeyRegistry
