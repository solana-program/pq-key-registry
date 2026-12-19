import PqKeyRegistry.Spec

/-!
# What the registry guarantees

Over every history of instructions and of whatever else the chain does to the
accounts (`Reach`):

- `registry_protected`: a registered root changes or goes away only with a
  signature by its ML-DSA-44 key, of a message for exactly that state of the
  registry. The wallet's ed25519 signature alone does not do it.
- `no_replay`: no message authorizes two instructions, so a signature is good
  once.
-/

namespace PqKeyRegistry

structure World where
  accounts : Accounts
  slot : UInt64

section

variable (env : Env)

/-- The registry of `wallet` that `address` holds, if it holds one. -/
def registryAt (accounts : Accounts) (address wallet : Address) : Option Registry :=
  match (accounts address).data with
  | .registry reg =>
    if (accounts address).owner = env.programId ∧ reg.accountVersion = accountVersion ∧
        reg.wallet = wallet then some reg
    else none
  | _ => none

/-- The registry of `wallet`: the one at its PDA. -/
def registryOf (accounts : Accounts) (wallet : Address) : Option Registry :=
  (env.findPda wallet).bind fun pda => registryAt env accounts pda.1 wallet

/-- What the chain may do to the accounts outside this program's
instructions: other programs, the System Program and the runtime.

- Time passes.
- Only the program changes the owner or the data of an account it owns.
  (Anyone may add lamports.)
- An account given to the program by its previous owner has zeroed data, so
  its `account_version` is 0: the runtime allows a change of owner only then. -/
structure EnvStep (w w' : World) : Prop where
  slot : w.slot ≤ w'.slot
  owned : ∀ a, (w.accounts a).owner = env.programId →
    (w'.accounts a).owner = env.programId ∧ (w'.accounts a).data = (w.accounts a).data
  assigned : ∀ a reg, (w.accounts a).owner ≠ env.programId →
    (w'.accounts a).owner = env.programId → (w'.accounts a).data = .registry reg →
    reg.accountVersion = 0

/-- The worlds reachable from `w`, with the successful instructions on the
way, oldest first. -/
inductive Reach : World → List Event → World → Prop
  | refl (w : World) : Reach w [] w
  | env {w w₁ w₂ : World} {events : List Event} :
      Reach w events w₁ → EnvStep env w₁ w₂ → Reach w events w₂
  | instruction {w w₁ : World} {events : List Event} {event : Event} {accounts : Accounts} :
      Reach w events w₁ → Transition env w₁.slot w₁.accounts event accounts →
      Reach w (events ++ [event]) ⟨accounts, w₁.slot⟩

/-- Every initialized registry sits at the PDA of its wallet. -/
def Invariant (accounts : Accounts) : Prop :=
  ∀ address reg, registryAt env accounts address reg.wallet = some reg →
    env.findPda reg.wallet = some (address, reg.bump)

/-- The message whose signature the instruction checked. -/
def Event.message : Event → Option Bytes
  | .create _ _ => none
  | .authorized reg authorization action =>
    some (PqKeyRegistry.message env.programId reg authorization.expiry action)

end

section

variable {env : Env}

theorem registryAt_eq_some {accounts : Accounts} {address wallet : Address} {reg : Registry} :
    registryAt env accounts address wallet = some reg ↔
      (accounts address).data = .registry reg ∧ (accounts address).owner = env.programId ∧
        reg.accountVersion = accountVersion ∧ reg.wallet = wallet := by
  unfold registryAt
  cases (accounts address).data with
  | registry reg' =>
    simp only [AccountData.registry.injEq]
    constructor
    · intro h
      split at h
      · rename_i hc
        cases h
        exact ⟨rfl, hc⟩
      · cases h
    · rintro ⟨rfl, hc⟩
      simp [hc]
  | empty => simp
  | short => simp

theorem registryAt_set_other (accounts : Accounts) {address a : Address} (account : Account)
    (wallet : Address) (h : a ≠ address) :
    registryAt env (accounts.set address account) a wallet = registryAt env accounts a wallet := by
  simp [registryAt, Accounts.set_other accounts account h]

theorem registryOf_eq_some {accounts : Accounts} {wallet : Address} {reg : Registry} :
    registryOf env accounts wallet = some reg ↔
      ∃ address bump, env.findPda wallet = some (address, bump) ∧
        registryAt env accounts address wallet = some reg := by
  unfold registryOf
  cases env.findPda wallet with
  | none => simp
  | some pda => obtain ⟨address, bump⟩ := pda; simp

/-- An initialized registry is the registry of its wallet. -/
theorem Invariant.registryOf_eq {accounts : Accounts} (hinv : Invariant env accounts)
    {address : Address} {reg : Registry} (howner : (accounts address).owner = env.programId)
    (hdata : (accounts address).data = .registry reg)
    (hversion : reg.accountVersion = accountVersion) :
    env.findPda reg.wallet = some (address, reg.bump) ∧
      registryOf env accounts reg.wallet = some reg := by
  have hat : registryAt env accounts address reg.wallet = some reg :=
    registryAt_eq_some.mpr ⟨hdata, howner, hversion, rfl⟩
  exact ⟨hinv address reg hat, registryOf_eq_some.mpr ⟨address, reg.bump, hinv address reg hat, hat⟩⟩

/-! ## What a step does to the registry of a wallet -/

theorem EnvStep.registryAt_eq {w w' : World} (h : EnvStep env w w') (address wallet : Address) :
    registryAt env w'.accounts address wallet = registryAt env w.accounts address wallet := by
  by_cases howner : (w.accounts address).owner = env.programId
  · obtain ⟨howner', hdata'⟩ := h.owned address howner
    simp [registryAt, howner, howner', hdata']
  · have hnone : registryAt env w.accounts address wallet = none := by
      unfold registryAt
      split <;> simp [howner]
    rw [hnone]
    cases hsome : registryAt env w'.accounts address wallet with
    | none => rfl
    | some reg =>
      obtain ⟨hdata', howner', hversion, _⟩ := registryAt_eq_some.mp hsome
      have := h.assigned address reg howner howner' hdata'
      rw [this] at hversion
      exact absurd hversion (by decide)

theorem EnvStep.registryOf_eq {w w' : World} (h : EnvStep env w w') (wallet : Address) :
    registryOf env w'.accounts wallet = registryOf env w.accounts wallet := by
  simp [registryOf, h.registryAt_eq]

theorem EnvStep.invariant {w w' : World} (h : EnvStep env w w')
    (hinv : Invariant env w.accounts) : Invariant env w'.accounts := by
  intro address reg hat
  rw [h.registryAt_eq] at hat
  exact hinv address reg hat

variable (env) in
/-- The registry that an instruction in `slot` leaves its wallet with. -/
def Event.result (slot : UInt64) : Event → Option Registry
  | .create wallet root =>
    (env.findPda wallet).map fun pda =>
      { accountVersion, bump := pda.2, wallet, root, createdSlot := slot, sequence := 0 }
  | .authorized reg _ (.update newRoot) =>
    some { reg with sequence := reg.sequence + 1, root := newRoot }
  | .authorized _ _ (.close _) => none

/-- The registries after an instruction: `Create` gives its wallet a
registry, `Update` replaces the one of its wallet, `Close` removes it, and the
registry of every other wallet stays as it is. -/
theorem Transition.registryOf_eq {slot : UInt64} {accounts accounts' : Accounts} {event : Event}
    (h : Transition env slot accounts event accounts') (hinv : Invariant env accounts)
    (wallet : Address) :
    registryOf env accounts' wallet =
      if wallet = event.wallet then event.result env slot else registryOf env accounts wallet := by
  cases h with
  | create wallet' address bump root hpda howner hdata hroot hrent =>
    simp only [Event.wallet, Event.result]
    by_cases hw : wallet = wallet'
    · subst hw
      simp [registryOf, hpda, registryAt]
    · simp only [hw, ↓reduceIte, registryOf]
      cases hf : env.findPda wallet with
      | none => rfl
      | some pda =>
        obtain ⟨a, b⟩ := pda
        simp only [Option.bind_some]
        by_cases ha : a = address
        · subst ha
          simp [registryAt, hdata, Ne.symm hw]
        · exact registryAt_set_other _ _ _ ha
  | update address reg authorization newRoot howner hdata hversion hroot hauth hseq =>
    obtain ⟨hpda, _⟩ := hinv.registryOf_eq howner hdata hversion
    simp only [Event.wallet, Event.result]
    by_cases hw : wallet = reg.wallet
    · subst hw
      simp [registryOf, hpda, registryAt, howner, hversion]
    · simp only [hw, ↓reduceIte, registryOf]
      cases hf : env.findPda wallet with
      | none => rfl
      | some pda =>
        obtain ⟨a, b⟩ := pda
        simp only [Option.bind_some]
        by_cases ha : a = address
        · subst ha
          simp [registryAt, hdata, Ne.symm hw]
        · exact registryAt_set_other _ _ _ ha
  | close address destination reg authorization howner hdata hversion hslot hauth hdest hsum =>
    obtain ⟨hpda, _⟩ := hinv.registryOf_eq howner hdata hversion
    simp only [Event.wallet, Event.result]
    by_cases hw : wallet = reg.wallet
    · subst hw
      simp [registryOf, hpda, registryAt]
    · simp only [hw, ↓reduceIte, registryOf]
      cases hf : env.findPda wallet with
      | none => rfl
      | some pda =>
        obtain ⟨a, b⟩ := pda
        simp only [Option.bind_some]
        by_cases ha : a = address
        · subst ha
          simp [registryAt, hdata, Ne.symm hw]
        · rw [registryAt_set_other _ _ _ ha]
          by_cases hd : a = destination
          · subst hd
            simp [registryAt]
          · exact registryAt_set_other _ _ _ hd

theorem Transition.registryOf_wallet {slot : UInt64} {accounts accounts' : Accounts}
    {event : Event} (h : Transition env slot accounts event accounts')
    (hinv : Invariant env accounts) :
    registryOf env accounts' event.wallet = event.result env slot := by
  simp [h.registryOf_eq hinv]

theorem Transition.registryOf_other {slot : UInt64} {accounts accounts' : Accounts}
    {event : Event} (h : Transition env slot accounts event accounts')
    (hinv : Invariant env accounts) {wallet : Address} (hw : wallet ≠ event.wallet) :
    registryOf env accounts' wallet = registryOf env accounts wallet := by
  simp [h.registryOf_eq hinv, hw]

theorem Transition.invariant {slot : UInt64} {accounts accounts' : Accounts} {event : Event}
    (h : Transition env slot accounts event accounts') (hinv : Invariant env accounts) :
    Invariant env accounts' := by
  intro a r hat
  cases h with
  | create wallet' address bump root hpda howner hdata hroot hrent =>
    by_cases ha : a = address
    · subst ha
      obtain ⟨hd, _⟩ := registryAt_eq_some.mp hat
      simp only [Accounts.set_same, AccountData.registry.injEq] at hd
      subst hd
      exact hpda
    · rw [registryAt_set_other _ _ _ ha] at hat
      exact hinv a r hat
  | update address reg authorization newRoot howner hdata hversion hroot hauth hseq =>
    by_cases ha : a = address
    · subst ha
      obtain ⟨hd, _⟩ := registryAt_eq_some.mp hat
      simp only [Accounts.set_same, AccountData.registry.injEq] at hd
      subst hd
      exact (hinv.registryOf_eq howner hdata hversion).1
    · rw [registryAt_set_other _ _ _ ha] at hat
      exact hinv a r hat
  | close address destination reg authorization howner hdata hversion hslot hauth hdest hsum =>
    by_cases ha : a = address
    · subst ha
      obtain ⟨hd, _⟩ := registryAt_eq_some.mp hat
      simp at hd
    · rw [registryAt_set_other _ _ _ ha] at hat
      by_cases hd : a = destination
      · subst hd
        exact hinv a r (by simpa [registryAt] using hat)
      · rw [registryAt_set_other _ _ _ hd] at hat
        exact hinv a r hat

theorem Reach.invariant {w w' : World} {events : List Event} (h : Reach env w events w')
    (hinv : Invariant env w.accounts) : Invariant env w'.accounts := by
  induction h with
  | refl => exact hinv
  | env _ hstep ih => exact hstep.invariant ih
  | instruction _ hstep ih => exact hstep.invariant ih

/-! ## A registered root is protected by its ML-DSA-44 key -/

/-- Every `Update` and `Close` on the way was authorized when it ran. -/
theorem Reach.authorized {w w' : World} {events : List Event} (h : Reach env w events w')
    {reg : Registry} {authorization : Authorization} {action : Action}
    (hmem : .authorized reg authorization action ∈ events) :
    ∃ slot, Authorized env reg authorization action slot := by
  induction h with
  | refl => simp at hmem
  | env _ _ ih => exact ih hmem
  | instruction _ hstep ih =>
    rcases List.mem_append.mp hmem with hmem | hmem
    · exact ih hmem
    · simp only [List.mem_singleton] at hmem
      subst hmem
      cases hstep with
      | update _ _ _ _ _ _ _ _ hauth _ => exact ⟨_, hauth⟩
      | close _ _ _ _ _ _ _ _ hauth _ _ => exact ⟨_, hauth⟩

/-- The registry of a wallet stays exactly as it is, root, slot and sequence
number, until an `Update` or `Close` authorized for that very state. -/
theorem Reach.registryOf_eq_or {w w' : World} {events : List Event} (h : Reach env w events w')
    (hinv : Invariant env w.accounts) {wallet : Address} {reg : Registry}
    (hreg : registryOf env w.accounts wallet = some reg) :
    registryOf env w'.accounts wallet = some reg ∨
      ∃ authorization action, .authorized reg authorization action ∈ events := by
  induction h with
  | refl => exact .inl hreg
  | env _ hstep ih =>
    rcases ih with ih | ih
    · exact .inl (by rw [hstep.registryOf_eq]; exact ih)
    · exact .inr ih
  | @instruction w₁ events event accounts hreach hstep ih =>
    rcases ih with ih | ⟨authorization, action, hmem⟩
    · have hinv₁ := hreach.invariant hinv
      by_cases hw : wallet = event.wallet
      · cases hstep with
        | create wallet' address bump root hpda howner hdata hroot hrent =>
          simp only [Event.wallet] at hw
          subst hw
          obtain ⟨a, b, hpda', hat⟩ := registryOf_eq_some.mp ih
          rw [hpda] at hpda'
          cases hpda'
          rw [(registryAt_eq_some.mp hat).1] at hdata
          cases hdata
        | update address reg' authorization newRoot howner hdata hversion hroot hauth hseq =>
          simp only [Event.wallet] at hw
          subst hw
          rw [(hinv₁.registryOf_eq howner hdata hversion).2] at ih
          cases ih
          exact .inr ⟨authorization, .update newRoot, by simp⟩
        | close address destination reg' authorization howner hdata hversion hslot hauth hdest
            hsum =>
          simp only [Event.wallet] at hw
          subst hw
          rw [(hinv₁.registryOf_eq howner hdata hversion).2] at ih
          cases ih
          exact .inr ⟨authorization, .close destination, by simp⟩
      · exact .inl ((hstep.registryOf_other hinv₁ hw).trans ih)
    · exact .inr ⟨authorization, action, by simp [hmem]⟩

/-- **A registered root is protected by its ML-DSA-44 key.** Let `publicKey`
be the ML-DSA-44 key of the root registered for `wallet`. Whatever
instructions run afterwards, with whatever ed25519 signatures, the registry
stays exactly as it is unless one of them carried a signature that verifies
under `publicKey`, of an `Update` or `Close` message for this state of the
registry, in a slot the message's expiry allows. -/
theorem registry_protected (cf : CollisionFree env.H) {w w' : World} {events : List Event}
    (h : Reach env w events w') (hinv : Invariant env w.accounts) {wallet : Address}
    {reg : Registry} (hreg : registryOf env w.accounts wallet = some reg)
    {owner : Authorization} {keySet : EncodedKeySet} {proof : Bytes}
    (hkey : owner.keyIsRegistered env.H reg keySet proof = true) :
    registryOf env w'.accounts wallet = some reg ∨
      ∃ (expiry : UInt32) (action : Action) (signature : Bytes) (slot : UInt64),
        env.mlDsaVerify owner.publicKey (message env.programId reg expiry action) signature = true ∧
          slot.toNat ≤ reg.createdSlot.toNat + expiry.toNat := by
  rcases h.registryOf_eq_or hinv hreg with hsame | ⟨authorization, action, hmem⟩
  · exact .inl hsame
  · obtain ⟨slot, hexpiry, ⟨keySet', proof', _, hkey'⟩, hsig⟩ := h.authorized hmem
    rw [keyIsRegistered_unique cf hkey' hkey] at hsig
    exact .inr ⟨authorization.expiry, action, authorization.signature, slot, hsig, hexpiry⟩

/-! ## A signature is good once -/

/-- `a` is an earlier state of a registry than `b`: created in an earlier
slot, or in the same slot with fewer updates. -/
def Registry.Before (a b : Registry) : Prop :=
  a.createdSlot.toNat < b.createdSlot.toNat ∨
    (a.createdSlot.toNat = b.createdSlot.toNat ∧ a.sequence.toNat < b.sequence.toNat)

/-- The registry of `reg`'s wallet has moved past the state `reg`, for good:
it is in a later state, or it is closed and any registry created from now on
is created in a later slot. -/
def Stale (env : Env) (world : World) (reg : Registry) : Prop :=
  match registryOf env world.accounts reg.wallet with
  | some current => reg.Before current
  | none => reg.createdSlot.toNat < world.slot.toNat

theorem EnvStep.stale {w w' : World} (h : EnvStep env w w') {reg : Registry}
    (hstale : Stale env w reg) : Stale env w' reg := by
  unfold Stale at hstale ⊢
  rw [h.registryOf_eq]
  split
  · rename_i current hcurrent
    simpa [hcurrent] using hstale
  · rename_i hcurrent
    have := UInt64.le_iff_toNat_le.mp h.slot
    simp only [hcurrent] at hstale
    omega

/-- The states that authorized instructions were for stay stale, and the
state an instruction is authorized for becomes stale as it runs. -/
theorem Transition.stale {slot : UInt64} {accounts accounts' : Accounts} {event : Event}
    (h : Transition env slot accounts event accounts') (hinv : Invariant env accounts)
    {reg : Registry}
    (hstale : Stale env ⟨accounts, slot⟩ reg ∨ ∃ authorization action,
      event = .authorized reg authorization action) :
    Stale env ⟨accounts', slot⟩ reg := by
  unfold Stale
  simp only
  by_cases hw : reg.wallet = event.wallet
  · have hafter := h.registryOf_wallet hinv
    rw [← hw] at hafter
    rw [hafter]
    cases h with
    | create wallet' address bump root hpda howner hdata hroot hrent =>
      simp only [Event.wallet] at hw
      rcases hstale with hstale | ⟨_, _, hevent⟩
      · have hbefore : registryOf env accounts reg.wallet = none := by
          simp [registryOf, hw, hpda, registryAt, hdata]
        simp only [Stale, hbefore] at hstale
        simp only [Event.result, hpda, Option.map_some]
        exact .inl hstale
      · cases hevent
    | update address reg' authorization newRoot howner hdata hversion hroot hauth hseq =>
      simp only [Event.wallet] at hw
      have hnext : (reg'.sequence + 1).toNat = reg'.sequence.toNat + 1 := by
        rw [UInt64.toNat_add]
        exact Nat.mod_eq_of_lt hseq
      rcases hstale with hstale | ⟨_, _, hevent⟩
      · simp only [Stale, hw, (hinv.registryOf_eq howner hdata hversion).2] at hstale
        simp only [Event.result, Registry.Before, hnext] at hstale ⊢
        omega
      · cases hevent
        simp only [Event.result, Registry.Before]
        exact .inr ⟨trivial, by omega⟩
    | close address destination reg' authorization howner hdata hversion hslot hauth hdest hsum =>
      simp only [Event.wallet] at hw
      have hslot := UInt64.lt_iff_toNat_lt.mp hslot
      rcases hstale with hstale | ⟨_, _, hevent⟩
      · simp only [Stale, hw, (hinv.registryOf_eq howner hdata hversion).2,
          Registry.Before] at hstale
        simp only [Event.result]
        omega
      · cases hevent
        exact hslot
  · rw [h.registryOf_other hinv hw]
    rcases hstale with hstale | ⟨_, _, hevent⟩
    · exact hstale
    · subst hevent
      exact absurd rfl hw

/-- The message of a state that the registry has moved past is not the
message of its current state. -/
theorem message_ne_of_stale {accounts : Accounts} {slot : UInt64} {old current : Registry}
    (hstale : Stale env ⟨accounts, slot⟩ old)
    (hcurrent : registryOf env accounts current.wallet = some current) {e e' : UInt32}
    {a a' : Action} : message env.programId old e a ≠ message env.programId current e' a' := by
  intro h
  obtain ⟨_, hw, hc, hs, _⟩ := message_inj h
  simp only [Stale, hw, hcurrent, Registry.Before, hc, hs] at hstale
  omega

/-- **A signature is good once.** No two instructions of a history are
authorized by the same message, whatever was signed and whoever sends it:
not a second time for the same registry, not for the registry of another
wallet, and not for a registry created again after `Close`. -/
theorem no_replay {w w' : World} {events : List Event} (h : Reach env w events w')
    (hinv : Invariant env w.accounts) : (events.filterMap (Event.message env)).Nodup := by
  suffices hall : (events.filterMap (Event.message env)).Nodup ∧
      ∀ reg authorization action, .authorized reg authorization action ∈ events →
        Stale env w' reg from hall.1
  induction h with
  | refl => simp
  | env _ hstep ih => exact ⟨ih.1, fun reg auth action hmem => hstep.stale (ih.2 reg auth action hmem)⟩
  | @instruction w₁ events event accounts hreach hstep ih =>
    have hinv₁ := hreach.invariant hinv
    refine ⟨?_, ?_⟩
    · rw [List.filterMap_append, List.nodup_append]
      refine ⟨ih.1, ?_, ?_⟩
      · cases hm : Event.message env event <;> simp [hm]
      · intro m hm m' hm'
        obtain ⟨old, hold, hmsg⟩ := List.mem_filterMap.mp hm
        obtain ⟨new, hnew, hmsg'⟩ := List.mem_filterMap.mp hm'
        simp only [List.mem_singleton] at hnew
        subst hnew
        cases old with
        | create _ _ => simp [Event.message] at hmsg
        | authorized reg authorization action =>
          have hstale := ih.2 reg authorization action hold
          simp only [Event.message, Option.some.injEq] at hmsg
          subst hmsg
          cases hstep with
          | create _ _ _ _ _ _ _ _ _ => simp [Event.message] at hmsg'
          | update address reg' authorization' newRoot howner hdata hversion hroot hauth hseq =>
            simp only [Event.message, Option.some.injEq] at hmsg'
            subst hmsg'
            exact message_ne_of_stale hstale (hinv₁.registryOf_eq howner hdata hversion).2
          | close address destination reg' authorization' howner hdata hversion hslot hauth hdest
              hsum =>
            simp only [Event.message, Option.some.injEq] at hmsg'
            subst hmsg'
            exact message_ne_of_stale hstale (hinv₁.registryOf_eq howner hdata hversion).2
    · intro reg authorization action hmem
      refine hstep.stale hinv₁ ?_
      rcases List.mem_append.mp hmem with hmem | hmem
      · exact .inl (ih.2 reg authorization action hmem)
      · exact .inr ⟨authorization, action, (List.mem_singleton.mp hmem).symm⟩

end

end PqKeyRegistry
