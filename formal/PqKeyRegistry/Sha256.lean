import PqKeyRegistry.Basic

/-!
# SHA-256

FIPS 180-4, to run the model on the known answers of the implementation
(`Vectors.lean`). No theorem depends on it: the theorems hold for any hash
function.
-/

namespace PqKeyRegistry.Sha256

def k : Array UInt32 :=
  #[0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]

structure State where
  (a b c d e f g h : UInt32)

def init : State :=
  ⟨0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19⟩

def rotr (x n : UInt32) : UInt32 := (x >>> n) ||| (x <<< (32 - n))

/-- `x` in `n` bytes, big-endian. -/
def beBytes (n x : Nat) : Bytes := (leBytes n x).reverse

/-- The message followed by a 1 bit, zeros and its length in bits, to a
multiple of 64 bytes. -/
def pad (message : Bytes) : Bytes :=
  message ++ [0x80] ++ List.replicate ((119 - message.length % 64) % 64) 0 ++
    beBytes 8 (message.length * 8)

def schedule (block : Array UInt8) : Array UInt32 := Id.run do
  let mut w : Array UInt32 := Array.mkEmpty 64
  for i in [0:16] do
    w := w.push <|
      (block[4 * i]!.toUInt32 <<< 24) ||| (block[4 * i + 1]!.toUInt32 <<< 16) |||
        (block[4 * i + 2]!.toUInt32 <<< 8) ||| block[4 * i + 3]!.toUInt32
  for i in [16:64] do
    let s0 := rotr w[i - 15]! 7 ^^^ rotr w[i - 15]! 18 ^^^ (w[i - 15]! >>> 3)
    let s1 := rotr w[i - 2]! 17 ^^^ rotr w[i - 2]! 19 ^^^ (w[i - 2]! >>> 10)
    w := w.push (w[i - 16]! + s0 + w[i - 7]! + s1)
  return w

def compress (s : State) (block : Array UInt8) : State := Id.run do
  let w := schedule block
  let mut t := s
  for i in [0:64] do
    let s1 := rotr t.e 6 ^^^ rotr t.e 11 ^^^ rotr t.e 25
    let ch := (t.e &&& t.f) ^^^ (~~~t.e &&& t.g)
    let temp1 := t.h + s1 + ch + k[i]! + w[i]!
    let s0 := rotr t.a 2 ^^^ rotr t.a 13 ^^^ rotr t.a 22
    let maj := (t.a &&& t.b) ^^^ (t.a &&& t.c) ^^^ (t.b &&& t.c)
    t := ⟨temp1 + s0 + maj, t.a, t.b, t.c, t.d + temp1, t.e, t.f, t.g⟩
  return ⟨s.a + t.a, s.b + t.b, s.c + t.c, s.d + t.d, s.e + t.e, s.f + t.f, s.g + t.g, s.h + t.h⟩

def wordBytes (x : UInt32) : Bytes :=
  [(x >>> 24).toUInt8, (x >>> 16).toUInt8, (x >>> 8).toUInt8, x.toUInt8]

end Sha256

open Sha256 in
def sha256 (message : Bytes) : Hash :=
  let padded := (pad message).toArray
  let s := Id.run do
    let mut s := init
    for i in [0:padded.size / 64] do
      s := compress s (padded.extract (64 * i) (64 * i + 64))
    return s
  ⟨wordBytes s.a ++ wordBytes s.b ++ wordBytes s.c ++ wordBytes s.d ++ wordBytes s.e ++
      wordBytes s.f ++ wordBytes s.g ++ wordBytes s.h, by simp [wordBytes]⟩

end PqKeyRegistry
