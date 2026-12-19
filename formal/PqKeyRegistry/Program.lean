import PqKeyRegistry.Authorization

/-!
# The program

Mirrors `program/src/lib.rs`, check by check and in the same order, as a
function from the accounts before an instruction to the accounts after it or
an error.

What the model takes from its environment, without modelling it:

- `Env.H` is SHA-256 and `Env.mlDsaVerify pk m sig` is FIPS 204
  `ML-DSA.Verify(pk, m, sig, ctx = "")`, false also for a key or a signature
  that does not decode.
- `Env.findPda wallet` is `derive_program_address(["registry", wallet])` and
  `Env.derivePda wallet bump` is `derive_address(["registry", wallet], bump)`,
  both under the program's ID.
- The System Program's `CreateAccountAllowPrefund` CPI in `Create` succeeds
  on an empty account owned by the System Program, and gives it to the
  program with zeroed data.
- The sysvars can be read, and no account is borrowed twice.

Account data is not modelled as bytes: it is empty, too short for a registry,
or holds the fields of a `Registry`, which is how `Registry::from_bytes_mut`
reads any data of at least `ACCOUNT_LEN` bytes.
-/

namespace PqKeyRegistry

/-- The program's own errors, `ProgramError::Custom(code)`. -/
inductive RegistryError
  | invalidRegistryAddress | alreadyInitialized | uninitialized | zeroRoot | walletMismatch
  | invalidDestination | invalidKeySet | keyNotInRoot | invalidSignature | notTopLevel
  | createdThisSlot | authorizationExpired
  deriving DecidableEq

def RegistryError.code : RegistryError → UInt32
  | invalidRegistryAddress => 0 | alreadyInitialized => 1 | uninitialized => 2 | zeroRoot => 3
  | walletMismatch => 4 | invalidDestination => 5 | invalidKeySet => 6 | keyNotInRoot => 7
  | invalidSignature => 8 | notTopLevel => 9 | createdThisSlot => 10 | authorizationExpired => 11

inductive ProgramError
  | invalidInstructionData | notEnoughAccountKeys | missingRequiredSignature | invalidArgument
  | incorrectProgramId | invalidSeeds | accountNotRentExempt | illegalOwner | invalidAccountData
  | arithmeticOverflow
  | custom (error : RegistryError)
  deriving DecidableEq

inductive AccountData
  /-- No data. -/
  | empty
  /-- Fewer than `ACCOUNT_LEN` bytes. -/
  | short
  /-- At least `ACCOUNT_LEN` bytes, read as a registry. -/
  | registry (registry : Registry)
  deriving DecidableEq

structure Account where
  lamports : Nat
  owner : Address
  data : AccountData

abbrev Accounts := Address → Account

def Accounts.set (accounts : Accounts) (address : Address) (account : Account) : Accounts :=
  fun a => if a = address then account else accounts a

@[simp] theorem Accounts.set_same (accounts : Accounts) (address : Address) (account : Account) :
    accounts.set address account address = account := by simp [Accounts.set]

theorem Accounts.set_other (accounts : Accounts) {address a : Address} (account : Account)
    (h : a ≠ address) : accounts.set address account a = accounts a := by simp [Accounts.set, h]

/-- An account as an instruction names it. -/
structure AccountMeta where
  address : Address
  isSigner : Bool
  isWritable : Bool

/-- What the program is deployed with and runs on. -/
structure Env where
  H : Bytes → Hash
  mlDsaVerify : (publicKey message signature : Bytes) → Bool
  programId : Address
  systemProgram : Address
  findPda : (wallet : Address) → Option (Address × UInt8)
  derivePda : (wallet : Address) → (bump : UInt8) → Address
  /-- The rent-exempt minimum for `ACCOUNT_LEN` bytes. -/
  rentMinimum : Nat

/-- What an instruction runs in. -/
structure Ctx where
  /-- The slot of the Clock sysvar. -/
  slot : UInt64
  /-- 1 for an instruction of the transaction itself; each CPI adds one. -/
  stackHeight : Nat

/-- Fails with `error` unless `condition` holds. -/
def require (condition : Bool) (error : ProgramError) : Except ProgramError Unit :=
  if condition then .ok () else .error error

@[simp] theorem require_ok {condition : Bool} {error : ProgramError} {u : Unit} :
    require condition error = .ok u ↔ condition = true := by
  cases condition <;> simp [require]

@[simp] theorem bind_ok {ε α β : Type} {x : Except ε α} {f : α → Except ε β} {b : β} :
    x >>= f = .ok b ↔ ∃ a, x = .ok a ∧ f a = .ok b := by
  cases x <;> simp [bind, Except.bind]

@[simp] theorem pure_ok {ε α : Type} {a b : α} : (pure a : Except ε α) = .ok b ↔ a = b := by
  simp [pure, Except.pure]

section

variable (env : Env)

def checkRegistryAccount (accounts : Accounts) (wallet registry : AccountMeta) :
    Except ProgramError Unit := do
  require wallet.isSigner .missingRequiredSignature
  require registry.isWritable .invalidArgument
  require (decide ((accounts registry.address).owner = env.programId))
    (if (accounts registry.address).owner = env.systemProgram then .custom .uninitialized
      else .illegalOwner)

/-- Checks that `registry` is `wallet`'s initialized registry and returns its
contents. -/
def load (accounts : Accounts) (wallet registry : AccountMeta) : Except ProgramError Registry :=
  match (accounts registry.address).data with
  | .registry reg => do
    require (reg.accountVersion == accountVersion) .invalidAccountData
    require (reg.wallet == wallet.address) (.custom .walletMismatch)
    require (registry.address == env.derivePda wallet.address reg.bump)
      (.custom .invalidRegistryAddress)
    pure reg
  | _ => .error .invalidAccountData

def checkExpiry (reg : Registry) (authorization : Authorization) (slot : UInt64) :
    Except ProgramError Unit :=
  require (!authorization.isExpired reg slot) (.custom .authorizationExpired)

/-- Checks that the key of `authorization` is the ML-DSA-44 key of the root
registered in `reg`, as the key set and the compact proof show. -/
def checkKey (reg : Registry) (authorization : Authorization) (keySetAndProof : Bytes) :
    Except ProgramError Unit :=
  match EncodedKeySet.splitPrefix keySetAndProof with
  | .error _ => .error (.custom .invalidKeySet)
  | .ok (keySet, proof) =>
    require (authorization.keyIsRegistered env.H reg keySet proof) (.custom .keyNotInRoot)

def checkSignature (authorization : Authorization) (message : Bytes) : Except ProgramError Unit :=
  require (env.mlDsaVerify authorization.publicKey message authorization.signature)
    (.custom .invalidSignature)

/-- Accounts: `[s] wallet`, `[w] registry`, `[] system_program`. -/
def processCreate (ctx : Ctx) (accounts : Accounts) (metas : List AccountMeta) (root : Hash) :
    Except ProgramError Accounts :=
  match metas with
  | wallet :: registry :: systemProgram :: _ => do
    require wallet.isSigner .missingRequiredSignature
    require registry.isWritable .invalidArgument
    require (root != zeroRoot) (.custom .zeroRoot)
    require (systemProgram.address == env.systemProgram) .incorrectProgramId
    match env.findPda wallet.address with
    | none => .error .invalidSeeds
    | some (expected, bump) => do
      require (registry.address == expected) (.custom .invalidRegistryAddress)
      let account := accounts registry.address
      require (account.owner == env.systemProgram && account.data == .empty)
        (.custom .alreadyInitialized)
      require (decide (env.rentMinimum ≤ account.lamports)) .accountNotRentExempt
      pure <| accounts.set registry.address
        { account with
          owner := env.programId
          data := .registry
            { accountVersion, bump, wallet := wallet.address, root, createdSlot := ctx.slot,
              sequence := 0 } }
  | _ => .error .notEnoughAccountKeys

/-- Accounts: `[s] wallet`, `[w] registry`. -/
def processUpdate (ctx : Ctx) (accounts : Accounts) (metas : List AccountMeta) (newRoot : Hash)
    (authorization : Authorization) (keySetAndProof : Bytes) : Except ProgramError Accounts :=
  match metas with
  | wallet :: registry :: _ => do
    checkRegistryAccount env accounts wallet registry
    let reg ← load env accounts wallet registry
    require (newRoot != zeroRoot) (.custom .zeroRoot)
    checkExpiry reg authorization ctx.slot
    checkKey env reg authorization keySetAndProof
    checkSignature env authorization
      (message env.programId reg authorization.expiry (.update newRoot))
    require (decide (reg.sequence.toNat + 1 < 2 ^ 64)) .arithmeticOverflow
    pure <| accounts.set registry.address
      { accounts registry.address with
        data := .registry { reg with sequence := reg.sequence + 1, root := newRoot } }
  | _ => .error .notEnoughAccountKeys

/-- Accounts: `[s] wallet`, `[w] registry`, `[w] destination`. -/
def processClose (ctx : Ctx) (accounts : Accounts) (metas : List AccountMeta)
    (authorization : Authorization) (keySetAndProof : Bytes) : Except ProgramError Accounts :=
  match metas with
  | wallet :: registry :: destination :: _ => do
    checkRegistryAccount env accounts wallet registry
    let reg ← load env accounts wallet registry
    require (decide (reg.createdSlot < ctx.slot)) (.custom .createdThisSlot)
    checkExpiry reg authorization ctx.slot
    checkKey env reg authorization keySetAndProof
    checkSignature env authorization
      (message env.programId reg authorization.expiry (.close destination.address))
    require destination.isWritable .invalidArgument
    require (destination.address != registry.address) (.custom .invalidDestination)
    let total := (accounts destination.address).lamports + (accounts registry.address).lamports
    require (decide (total < 2 ^ 64)) .arithmeticOverflow
    pure <|
      (accounts.set destination.address { accounts destination.address with lamports := total }).set
        registry.address { lamports := 0, owner := env.systemProgram, data := .empty }
  | _ => .error .notEnoughAccountKeys

/-! ## Instruction data -/

/-- A little-endian integer: `from_le_bytes`. -/
def leNat : Bytes → Nat
  | [] => 0
  | b :: rest => b.toNat + 256 * leNat rest

/-- The 32 bytes that `bytes` starts with, and the bytes after them. -/
def take32 (bytes : Bytes) : Option (Bytes32 × Bytes) :=
  if h : 32 ≤ bytes.length then some (⟨bytes.take 32, by simp; omega⟩, bytes.drop 32) else none

def publicKeyLen : Nat := SchemeId.mlDsa44.publicKeyLen
def signatureLen : Nat := SchemeId.mlDsa44.maxSignatureLen

/-- The `Authorization` that `bytes` starts with, and the bytes after it. -/
def takeAuthorization (bytes : Bytes) : Option (Authorization × Bytes) :=
  if bytes.length < publicKeyLen + signatureLen + 4 then none
  else
    some
      ({ publicKey := bytes.take publicKeyLen
         signature := (bytes.drop publicKeyLen).take signatureLen
         expiry := UInt32.ofNat (leNat ((bytes.drop (publicKeyLen + signatureLen)).take 4)) },
        bytes.drop (publicKeyLen + signatureLen + 4))

/-- The entrypoint. `Create` ignores what follows its root; `Update` and
`Close` read the key set and the proof there. -/
def processInstruction (ctx : Ctx) (accounts : Accounts) (metas : List AccountMeta)
    (data : Bytes) : Except ProgramError Accounts := do
  require (ctx.stackHeight == 1) (.custom .notTopLevel)
  match data with
  | [] => .error .invalidInstructionData
  | discriminant :: rest =>
    if discriminant = 0 then
      match take32 rest with
      | none => .error .invalidInstructionData
      | some (root, _) => processCreate env ctx accounts metas root
    else if discriminant = 1 then
      match take32 rest with
      | none => .error .invalidInstructionData
      | some (newRoot, rest) =>
        match takeAuthorization rest with
        | none => .error .invalidInstructionData
        | some (authorization, keySetAndProof) =>
          processUpdate env ctx accounts metas newRoot authorization keySetAndProof
    else if discriminant = 2 then
      match takeAuthorization rest with
      | none => .error .invalidInstructionData
      | some (authorization, keySetAndProof) =>
        processClose env ctx accounts metas authorization keySetAndProof
    else .error .invalidInstructionData

end

end PqKeyRegistry
