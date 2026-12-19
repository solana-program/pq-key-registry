import PqKeyRegistry.Basic

/-!
# Signature scheme identifiers

Mirrors `interface/src/scheme.rs`.
-/

namespace PqKeyRegistry

/-- Height of the key tree. -/
def treeHeight : Nat := 5
/-- Number of leaves of the key tree. -/
def numLeaves : Nat := 2 ^ treeHeight

inductive SchemeId
  | mlDsa44 | mlDsa65 | mlDsa87
  | fnDsaR3_512 | fnDsaR3_1024
  | slhDsaSha2_128s | slhDsaShake128s | slhDsaSha2_192s | slhDsaShake192s
  | slhDsaSha2_256s | slhDsaShake256s
  deriving DecidableEq, Repr

namespace SchemeId

def toU16 : SchemeId → UInt16
  | mlDsa44 => 0x0101 | mlDsa65 => 0x0102 | mlDsa87 => 0x0103
  | fnDsaR3_512 => 0x0201 | fnDsaR3_1024 => 0x0202
  | slhDsaSha2_128s => 0x0301 | slhDsaShake128s => 0x0302 | slhDsaSha2_192s => 0x0303
  | slhDsaShake192s => 0x0304 | slhDsaSha2_256s => 0x0305 | slhDsaShake256s => 0x0306

def all : List SchemeId :=
  [mlDsa44, mlDsa65, mlDsa87, fnDsaR3_512, fnDsaR3_1024, slhDsaSha2_128s, slhDsaShake128s,
    slhDsaSha2_192s, slhDsaShake192s, slhDsaSha2_256s, slhDsaShake256s]

def fromU16 (v : UInt16) : Option SchemeId := all.find? fun s => s.toU16 == v

/-- Encoded public key length in bytes. -/
def publicKeyLen : SchemeId → Nat
  | mlDsa44 => 1312 | mlDsa65 => 1952 | mlDsa87 => 2592
  | fnDsaR3_512 => 897 | fnDsaR3_1024 => 1793
  | slhDsaSha2_128s | slhDsaShake128s => 32
  | slhDsaSha2_192s | slhDsaShake192s => 48
  | slhDsaSha2_256s | slhDsaShake256s => 64

/-- Maximum encoded signature length in bytes. -/
def maxSignatureLen : SchemeId → Nat
  | mlDsa44 => 2420 | mlDsa65 => 3309 | mlDsa87 => 4627
  | fnDsaR3_512 => 752 | fnDsaR3_1024 => 1462
  | slhDsaSha2_128s | slhDsaShake128s => 7856
  | slhDsaSha2_192s | slhDsaShake192s => 16224
  | slhDsaSha2_256s | slhDsaShake256s => 29792

theorem fromU16_toU16 (s : SchemeId) : fromU16 s.toU16 = some s := by
  cases s <;> decide

theorem toU16_of_fromU16 {v : UInt16} {s : SchemeId} (h : fromU16 v = some s) : s.toU16 = v := by
  have := List.find?_some h
  simpa using this

/-- IDs are never reused: distinct schemes have distinct IDs. -/
theorem toU16_inj {s t : SchemeId} (h : s.toU16 = t.toU16) : s = t := by
  have := fromU16_toU16 s
  rw [h, fromU16_toU16] at this
  exact (Option.some.inj this).symm

/-- ML-DSA-44 has the lowest ID. -/
theorem mlDsa44_le (s : SchemeId) : mlDsa44.toU16 ≤ s.toU16 := by
  cases s <;> decide

end SchemeId

end PqKeyRegistry
