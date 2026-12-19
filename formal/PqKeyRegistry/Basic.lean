/-!
# Bytes, fixed-width integers and hashes

The byte-level vocabulary of `docs/PROTOCOL.md`, section "Conventions".
-/

namespace PqKeyRegistry

abbrev Bytes := List UInt8

/-- `x` in `n` bytes, little-endian: Rust's `to_le_bytes`. -/
def leBytes : Nat → Nat → Bytes
  | 0, _ => []
  | n + 1, x => UInt8.ofNat (x % 256) :: leBytes n (x / 256)

@[simp] theorem leBytes_length (n x : Nat) : (leBytes n x).length = n := by
  induction n generalizing x with
  | zero => rfl
  | succ n ih => simp [leBytes, ih]

theorem leBytes_inj {n x y : Nat} (hx : x < 256 ^ n) (hy : y < 256 ^ n)
    (h : leBytes n x = leBytes n y) : x = y := by
  induction n generalizing x y with
  | zero => simp at hx hy; omega
  | succ n ih =>
    simp only [leBytes, List.cons.injEq] at h
    have hlow : x % 256 = y % 256 := by
      have := congrArg UInt8.toNat h.1
      simp at this
      omega
    have hhigh : x / 256 = y / 256 :=
      ih (by rw [Nat.pow_succ] at hx; omega) (by rw [Nat.pow_succ] at hy; omega) h.2
    omega

def u16le (x : UInt16) : Bytes := leBytes 2 x.toNat
def u32le (x : UInt32) : Bytes := leBytes 4 x.toNat
def u64le (x : UInt64) : Bytes := leBytes 8 x.toNat

@[simp] theorem u16le_length (x : UInt16) : (u16le x).length = 2 := leBytes_length ..
@[simp] theorem u32le_length (x : UInt32) : (u32le x).length = 4 := leBytes_length ..
@[simp] theorem u64le_length (x : UInt64) : (u64le x).length = 8 := leBytes_length ..

theorem u16le_inj {x y : UInt16} (h : u16le x = u16le y) : x = y :=
  UInt16.toNat_inj.mp (leBytes_inj x.toNat_lt y.toNat_lt h)

theorem u32le_inj {x y : UInt32} (h : u32le x = u32le y) : x = y :=
  UInt32.toNat_inj.mp (leBytes_inj x.toNat_lt y.toNat_lt h)

theorem u64le_inj {x y : UInt64} (h : u64le x = u64le y) : x = y :=
  UInt64.toNat_inj.mp (leBytes_inj x.toNat_lt y.toNat_lt h)

/-- A 32-byte array: a hash or an address. -/
structure Bytes32 where
  bytes : Bytes
  size : bytes.length = 32
  deriving DecidableEq

attribute [simp] Bytes32.size

theorem Bytes32.eq_of_bytes {a b : Bytes32} (h : a.bytes = b.bytes) : a = b := by
  cases a; cases b; simp_all

/-- `[0; 32]`. -/
def Bytes32.zero : Bytes32 := ⟨List.replicate 32 0, by simp⟩

abbrev Hash := Bytes32
abbrev Address := Bytes32

/-- The bytes of an ASCII string. -/
def ascii (s : String) : Bytes := s.toList.map fun c => UInt8.ofNat c.toNat

/-- `tag(s) = len(s):u8 ‖ s`. -/
def tagged (tag : Bytes) : Bytes := UInt8.ofNat tag.length :: tag

/-- The hash function has no collisions. No function from byte strings to 32
bytes is injective, so no theorem can be instantiated with SHA-256 itself: a
theorem `CollisionFree H → P` is to be read as "`P`, or a collision of `H`"
(`collision_or`). -/
def CollisionFree (H : Bytes → Hash) : Prop := ∀ a b, H a = H b → a = b

/-- What a theorem under `CollisionFree H` says about any `H`. -/
theorem collision_or {H : Bytes → Hash} {P : Prop} (h : CollisionFree H → P) :
    P ∨ ∃ a b, a ≠ b ∧ H a = H b :=
  Classical.byCases (fun hp : P => Or.inl hp) fun hnp =>
    Or.inr <| Classical.byContradiction fun hno =>
      hnp <| h fun a b hab => Classical.byContradiction fun hne => hno ⟨a, b, hne, hab⟩

end PqKeyRegistry
