import PqKeyRegistry.Scheme

/-!
# The encoded key set

Mirrors `interface/src/key_set.rs`:

```text
key_set = n:u8 ‖ n × scheme_id:u16     (n entries, strictly increasing)
```
-/

namespace PqKeyRegistry

/-- The scheme ID of one encoded entry: `u16::from_le_bytes([a, b])`. -/
def entry (a b : UInt8) : UInt16 := UInt16.ofNat (a.toNat + 256 * b.toNat)

/-- The IDs of the full two-byte entries: `chunks(ENTRY_LEN).map(entry)`. `parse`
has checked that the length is even when it calls this. -/
def entries : Bytes → List UInt16
  | a :: b :: rest => entry a b :: entries rest
  | _ => []

inductive KeySetError
  | empty
  | badLength
  | unknownScheme (id : UInt16)
  | missingMlDsa44
  | notIncreasing (s : SchemeId)
  deriving DecidableEq

/-- The loop of `EncodedKeySet::parse`: every ID is known and greater than the
one before it. -/
def checkEntries (prev : UInt16) : List UInt16 → Except KeySetError Unit
  | [] => .ok ()
  | id :: rest =>
    match SchemeId.fromU16 id with
    | none => .error (.unknownScheme id)
    | some s => if id ≤ prev then .error (.notIncreasing s) else checkEntries id rest

/-- A key set in its encoding. `parse` returns canonical ones only. -/
structure EncodedKeySet where
  bytes : Bytes
  deriving DecidableEq

namespace EncodedKeySet

/-- `EncodedKeySet::parse`. -/
def parse (bytes : Bytes) : Except KeySetError EncodedKeySet :=
  match bytes with
  | [] => .error .empty
  | n :: es =>
    if n = 0 then .error .empty
    else if es.length ≠ n.toNat * 2 then .error .badLength
    else
      match checkEntries 0 (entries es) with
      | .error e => .error e
      | .ok () =>
        if (entries es).head? ≠ some SchemeId.mlDsa44.toU16 then .error .missingMlDsa44
        else .ok ⟨bytes⟩

/-- `EncodedKeySet::split_prefix`: the key set that `bytes` starts with, and
the bytes after it. -/
def splitPrefix (bytes : Bytes) : Except KeySetError (EncodedKeySet × Bytes) :=
  match bytes with
  | [] => .error .empty
  | n :: _ =>
    let len := n.toNat * 2 + 1
    if bytes.length < len then .error .badLength
    else
      match parse (bytes.take len) with
      | .error e => .error e
      | .ok ks => .ok (ks, bytes.drop len)

/-- The scheme of every key, in leaf order. -/
def schemes (ks : EncodedKeySet) : List SchemeId :=
  (entries ks.bytes.tail).filterMap SchemeId.fromU16

/-- Number of committed keys. -/
def len (ks : EncodedKeySet) : Nat := (ks.bytes.headD 0).toNat

/-- `Iterator::position`. -/
def position (s : SchemeId) : List SchemeId → Option Nat
  | [] => none
  | t :: ts => if t = s then some 0 else (position s ts).map (· + 1)

/-- The leaf index of the key of `scheme`, if the key set commits to one. -/
def leafIndex (ks : EncodedKeySet) (s : SchemeId) : Option Nat := position s ks.schemes

/-- What `parse` accepts. -/
structure Canonical (ks : EncodedKeySet) : Prop where
  parsed : parse ks.bytes = .ok ks

end EncodedKeySet

open EncodedKeySet

theorem entries_length (es : Bytes) : (entries es).length = es.length / 2 := by
  induction es using entries.induct with
  | case1 a b rest ih => simp [entries, ih]; omega
  | case2 es h =>
    match es, h with
    | [], _ => simp [entries]
    | [_], _ => simp [entries]
    | a :: b :: rest, h => exact absurd rfl (h a b rest)

theorem checkEntries_ok {prev : UInt16} {l : List UInt16} (h : checkEntries prev l = .ok ()) :
    (∀ id ∈ l, ∃ s, SchemeId.fromU16 id = some s) ∧ List.Pairwise (· < ·) (prev :: l) := by
  induction l generalizing prev with
  | nil => simp
  | cons id rest ih =>
    simp only [checkEntries] at h
    split at h
    · cases h
    · rename_i s hs
      split at h
      · cases h
      · rename_i hlt
        have hlt : prev < id := by simpa [UInt16.not_le] using hlt
        obtain ⟨hknown, hpair⟩ := ih h
        refine ⟨?_, ?_⟩
        · intro x hx
          rcases List.mem_cons.mp hx with rfl | hx
          · exact ⟨s, hs⟩
          · exact hknown x hx
        · rw [List.pairwise_cons] at hpair ⊢
          refine ⟨?_, List.pairwise_cons.mpr hpair⟩
          intro x hx
          rcases List.mem_cons.mp hx with rfl | hx
          · exact hlt
          · exact UInt16.lt_trans hlt (hpair.1 x hx)

theorem parse_ok {b : Bytes} {ks : EncodedKeySet} (h : parse b = .ok ks) :
    ks.bytes = b ∧ ∃ n es, b = n :: es ∧ n ≠ 0 ∧ es.length = n.toNat * 2 ∧
      checkEntries 0 (entries es) = .ok () ∧
      (entries es).head? = some SchemeId.mlDsa44.toU16 := by
  unfold parse at h
  split at h
  · cases h
  · rename_i n es
    split at h
    · cases h
    · split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · cases h
          · rename_i hn hlen _ hcheck hhead
            cases h
            exact ⟨rfl, n, es, rfl, hn, by simpa using hlen, hcheck, by simpa using hhead⟩

theorem parse_bytes {b : Bytes} {ks : EncodedKeySet} (h : parse b = .ok ks) : ks.bytes = b :=
  (parse_ok h).1

theorem parse_canonical {b : Bytes} {ks : EncodedKeySet} (h : parse b = .ok ks) : Canonical ks :=
  ⟨by rw [parse_bytes h]; exact h⟩

theorem filterMap_fromU16 {l : List UInt16} (h : ∀ id ∈ l, ∃ s, SchemeId.fromU16 id = some s) :
    (l.filterMap SchemeId.fromU16).map SchemeId.toU16 = l := by
  induction l with
  | nil => rfl
  | cons id rest ih =>
    obtain ⟨s, hs⟩ := h id (by simp)
    have := ih fun x hx => h x (by simp [hx])
    simp [hs, SchemeId.toU16_of_fromU16 hs, this]

namespace EncodedKeySet.Canonical

variable {ks : EncodedKeySet} (hc : Canonical ks)
include hc

/-- The IDs of the schemes are the encoded entries. -/
theorem schemes_ids : ks.schemes.map SchemeId.toU16 = entries ks.bytes.tail := by
  obtain ⟨_, n, es, hb, _, _, hcheck, _⟩ := parse_ok hc.parsed
  simp only [schemes, hb, List.tail_cons]
  exact filterMap_fromU16 (checkEntries_ok hcheck).1

/-- The key set has one key per entry. -/
theorem schemes_length : ks.schemes.length = ks.len := by
  have := congrArg List.length hc.schemes_ids
  obtain ⟨_, n, es, hb, _, hlen, _, _⟩ := parse_ok hc.parsed
  simp only [List.length_map, entries_length, hb, List.tail_cons] at this
  simp [len, hb]; omega

/-- A key set has at least one key. -/
theorem len_pos : 0 < ks.len := by
  obtain ⟨_, n, es, hb, hn, _, _, _⟩ := parse_ok hc.parsed
  have : n.toNat ≠ 0 := fun h => hn (UInt8.toNat_inj.mp h)
  simp [len, hb]; omega

/-- Scheme IDs strictly increase, so no scheme is listed twice. -/
theorem schemes_increasing : ks.schemes.Pairwise fun s t => s.toU16 < t.toU16 := by
  obtain ⟨_, n, es, hb, _, _, hcheck, _⟩ := parse_ok hc.parsed
  have h := (List.pairwise_cons.mp (checkEntries_ok hcheck).2).2
  have hids := hc.schemes_ids
  simp only [hb, List.tail_cons] at hids
  rw [← hids, List.pairwise_map] at h
  exact h

/-- The first scheme is ML-DSA-44. -/
theorem schemes_head : ∃ rest, ks.schemes = SchemeId.mlDsa44 :: rest := by
  obtain ⟨_, n, es, hb, _, _, _, hhead⟩ := parse_ok hc.parsed
  have hids := hc.schemes_ids
  simp only [hb, List.tail_cons] at hids
  rw [← hids] at hhead
  match hs : ks.schemes, hhead with
  | [], h => simp at h
  | s :: rest, h =>
    simp only [List.map_cons, List.head?_cons, Option.some.injEq] at h
    exact ⟨rest, by rw [SchemeId.toU16_inj h]⟩

/-- The ML-DSA-44 key sits at leaf 0. -/
theorem leafIndex_mlDsa44 : ks.leafIndex .mlDsa44 = some 0 := by
  obtain ⟨rest, h⟩ := hc.schemes_head
  simp [leafIndex, h, position]

end EncodedKeySet.Canonical

theorem position_get {s : SchemeId} {l : List SchemeId} {i : Nat} (h : position s l = some i) :
    l[i]? = some s := by
  induction l generalizing i with
  | nil => simp [position] at h
  | cons t ts ih =>
    simp only [position] at h
    split at h
    · cases h; simp_all
    · match hp : position s ts, h with
      | some j, h =>
        simp only [Option.map_some, Option.some.injEq] at h
        subst h
        simpa using ih hp

/-- A leaf holds the key of one scheme. -/
theorem leafIndex_inj {ks : EncodedKeySet} {s t : SchemeId} {i : Nat}
    (hs : ks.leafIndex s = some i) (ht : ks.leafIndex t = some i) : s = t := by
  have := position_get hs
  rw [position_get ht] at this
  exact (Option.some.inj this).symm

/-- `split_prefix` splits its input and parses the first part. -/
theorem splitPrefix_ok {b rest : Bytes} {ks : EncodedKeySet}
    (h : splitPrefix b = .ok (ks, rest)) : b = ks.bytes ++ rest ∧ Canonical ks := by
  unfold splitPrefix at h
  split at h
  · cases h
  · rename_i n tl
    simp only at h
    split at h
    · cases h
    · split at h
      · cases h
      · rename_i ks' hp
        cases h
        refine ⟨?_, parse_canonical hp⟩
        rw [parse_bytes hp, List.take_append_drop]

/-- The encoding gives its own length: a canonical key set followed by
anything splits back into the two. -/
theorem splitPrefix_append {ks : EncodedKeySet} (hc : Canonical ks) (rest : Bytes) :
    splitPrefix (ks.bytes ++ rest) = .ok (ks, rest) := by
  obtain ⟨_, n, es, hb, _, hlen, _, _⟩ := parse_ok hc.parsed
  have hl : ks.bytes.length = n.toNat * 2 + 1 := by simp [hb, hlen]
  have htake : (ks.bytes ++ rest).take (n.toNat * 2 + 1) = ks.bytes := by
    rw [← hl, List.take_left]
  have hdrop : (ks.bytes ++ rest).drop (n.toNat * 2 + 1) = rest := by
    rw [← hl, List.drop_left]
  unfold splitPrefix
  rw [hb] at htake hdrop ⊢
  simp only [List.cons_append] at htake hdrop ⊢
  rw [htake, hdrop, ← hb, hc.parsed]
  simp [hlen]

end PqKeyRegistry
