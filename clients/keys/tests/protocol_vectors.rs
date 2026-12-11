//! End-to-end test vectors for other clients: `vectors/protocol_v1.json`.
//!
//! The file walks every step of `docs/PROTOCOL.md` for a few fixed wallets:
//! wallet seed, PRK, the keygen seed of each key, its public key and
//! `H(pk)`, the leaves, the Merkle proof of every key, `tree_root` and the
//! registered root, plus update locks, key set encodings (valid and invalid)
//! and the tree of empty leaves; imported keys, passphrase locks and key
//! files (valid and invalid). This test rebuilds the whole file from the
//! code and fails if anything differs, so the vectors cannot drift from the
//! implementation. After an intended change (which, for v1, the spec forbids),
//! regenerate it with:
//!
//! ```text
//! PQ_KEY_REGISTRY_WRITE_VECTORS=1 cargo test -p solana-pq-key-registry-keys --test protocol_vectors
//! ```

use {
    hkdf::Hkdf,
    serde_json::{json, Value},
    sha2::Sha256,
    solana_address::Address,
    solana_pq_key_registry_interface::{
        key_set::EncodedKeySet,
        lock::{lock_of, LockNonce},
        merkle::{
            leaf_hash, node_hash, public_key_hash, registered_root, tree_root_from_proof,
            verify_key, EMPTY_LEAF,
        },
        scheme::{SchemeId, TREE_HEIGHT},
        tag_len,
    },
    solana_pq_key_registry_keys::{
        backend::{RustCryptoBackend, SignatureBackend},
        derive::{LockSecret, WalletSeed, PASSPHRASE_PARAMS, PASSPHRASE_SALT, SALT},
        keyfile::{KeyFile, KEY_FILE_FORMAT},
        keyset::KeySet,
        tree::{
            checked_commitment, checked_commitment_with, Commitment, ImportedKey,
            SELF_CHECK_MESSAGE,
        },
    },
};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/protocol_v1.json");
const VECTORS: &str = include_str!("../vectors/protocol_v1.json");

/// The wallet of the BIP39 mnemonic `abandon × 11, about` (no passphrase)
/// at `m/44'/501'/0'/0'`, the first 32 bytes of its keypair. The CLI test
/// `mnemonic_to_root_vector` pins the same wallet's default root.
const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const MNEMONIC_PATH: &str = "m/44'/501'/0'/0'";
const MNEMONIC_SEED: &str = "37df573b3ac4ad5b522e064e25b63ea16bcbe79d449e81a0268d1047948bb445";

fn hex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).unwrap();
    out
}

fn prk_hex(secret: &[u8; 32]) -> String {
    let salt = [&tag_len(SALT)[..], SALT].concat();
    let (prk, _) = Hkdf::<Sha256>::extract(Some(&salt), secret);
    hex::encode(prk.as_slice())
}

fn commitment_vector(wallet: &WalletSeed, key_set: &KeySet) -> Value {
    let c = checked_commitment(&RustCryptoBackend, wallet, key_set).unwrap();
    commitment_json(&c, Some(wallet))
}

/// `wallet` derives every key that is not imported.
fn commitment_json(c: &Commitment, wallet: Option<&WalletSeed>) -> Value {
    let encoded = c.key_set.encoded();
    let keys: Vec<Value> = c
        .keys
        .iter()
        .map(|k| {
            let pk_hash = public_key_hash(&k.public_key);
            let leaf = leaf_hash(k.scheme, k.key_index, &pk_hash);
            assert_eq!(leaf, c.tree.leaf(k.leaf_index));
            let proof = c.tree.proof(k.leaf_index);
            // The proof leads to the registered root, independently of the
            // tree that produced it.
            assert_eq!(
                tree_root_from_proof(&leaf, k.leaf_index, &proof),
                Some(c.tree.tree_root())
            );
            assert!(verify_key(
                &c.root(),
                &c.wallet,
                &encoded,
                k.scheme,
                k.key_index,
                &pk_hash,
                &proof
            ));
            let mut key = json!({
                "scheme_id": k.scheme.to_string(),
                "scheme": k.scheme.name(),
                "key_index": k.key_index,
                "leaf_index": k.leaf_index,
                "imported": k.imported,
                "public_key": hex::encode(&k.public_key),
                "public_key_hash": hex::encode(pk_hash),
                "leaf": hex::encode(leaf),
                "proof": proof.iter().map(hex::encode).collect::<Vec<_>>(),
            });
            if !k.imported {
                let seed = wallet.unwrap().keygen_seed(k.scheme, k.key_index);
                key["keygen_seed"] = json!(hex::encode(seed));
            }
            key
        })
        .collect();
    let root = c.root();
    assert_eq!(
        root,
        registered_root(&c.wallet, &encoded, &c.tree.tree_root())
    );
    json!({
        "key_set": c.key_set.to_string(),
        "key_set_encoded": hex::encode(encoded.as_bytes()),
        "keys": keys,
        "tree_root": hex::encode(c.tree.tree_root()),
        "root": hex::encode(root),
    })
}

fn wallet_vector(
    name: &str,
    seed: [u8; 32],
    origin: Value,
    key_sets: &[KeySet],
    nonces: &[LockNonce],
) -> Value {
    let wallet = WalletSeed::new(seed);
    let locks: Vec<Value> = nonces
        .iter()
        .map(|nonce| {
            let unlock = wallet.unlock(nonce);
            assert_eq!(wallet.lock(nonce), lock_of(&unlock));
            json!({
                "lock_nonce": hex::encode(nonce),
                "unlock": hex::encode(*unlock),
                "lock": hex::encode(wallet.lock(nonce)),
            })
        })
        .collect();
    json!({
        "name": name,
        "origin": origin,
        "wallet_seed": hex::encode(seed),
        "wallet": hex::encode(wallet.address()),
        "wallet_base58": Address::new_from_array(wallet.address()).to_string(),
        "prk": prk_hex(&seed),
        "commitments": key_sets
            .iter()
            .map(|s| commitment_vector(&wallet, s))
            .collect::<Vec<_>>(),
        "locks": locks,
    })
}

/// `node(level)` of a tree whose leaves are all empty, from the leaves up.
fn empty_tree() -> Vec<String> {
    let mut node = EMPTY_LEAF;
    let mut levels = vec![hex::encode(node)];
    for _ in 0..TREE_HEIGHT {
        node = node_hash(&node, &node);
        levels.push(hex::encode(node));
    }
    levels
}

fn key_set_vectors() -> Value {
    let valid: Vec<Value> = [
        "0x0101=1,0x0201=1,0x0301=1",
        "0x0101=3,0x0201=2",
        "0x0101=1,0x0306=31",
        "0x0101=1,0x0102=1,0x0103=1,0x0201=1,0x0202=1,0x0301=1,0x0302=1,0x0303=1,0x0304=1,0x0305=1,0x0306=1",
    ]
    .iter()
    .map(|text| {
        let set: KeySet = text.parse().unwrap();
        assert_eq!(&set.to_string(), text);
        json!({
            "text": text,
            "encoded": hex::encode(set.encoded().as_bytes()),
            "leaves": set
                .leaves()
                .map(|(i, s, k)| json!({"leaf_index": i, "scheme_id": s.to_string(), "key_index": k}))
                .collect::<Vec<_>>(),
        })
    })
    .collect();
    let invalid: Vec<Value> = [
        ("", "empty"),
        ("00", "no entries"),
        ("010101", "truncated entry"),
        ("0101010100", "trailing byte"),
        ("01010100", "zero count"),
        ("01999901", "unknown scheme ID"),
        ("01000001", "scheme ID 0 (none)"),
        ("02010201010101", "IDs out of order"),
        ("02010101010101", "duplicate scheme"),
        ("0201011e010203", "33 keys"),
        ("01020101", "ML-DSA-65 only, no ML-DSA-44"),
        ("02010201010301", "FN-DSA-512 and SLH-DSA, no ML-DSA-44"),
    ]
    .iter()
    .map(|(encoded, why)| {
        let bytes = hex::decode(encoded).unwrap();
        let err = EncodedKeySet::parse(&bytes).unwrap_err();
        let variant = format!("{err:?}");
        let variant = variant.split('(').next().unwrap();
        json!({"encoded": encoded, "why": why, "error": variant})
    })
    .collect();
    json!({"valid": valid, "invalid": invalid})
}

/// The holder of an imported key generates it from `holder_seed` with the
/// deterministic keygen, so the vector can be reproduced. Any key pair of
/// the scheme would do: the spec does not say how imported keys are made.
fn holder_key(scheme: SchemeId, fill: u8) -> (Vec<u8>, ImportedKey) {
    let holder_seed = vec![fill; scheme.keygen_seed_len()];
    let kp = RustCryptoBackend
        .keypair_from_seed(scheme, &holder_seed)
        .unwrap();
    let signature = RustCryptoBackend
        .sign(scheme, &kp.secret_key, SELF_CHECK_MESSAGE)
        .unwrap();
    let key = ImportedKey {
        scheme,
        key_index: 0,
        public_key: kp.public_key,
        self_check_signature: signature,
    };
    (holder_seed, key)
}

fn imported_vector(
    name: &str,
    address: [u8; 32],
    seed: Option<&WalletSeed>,
    key_set: &KeySet,
    holders: &[(SchemeId, u8)],
) -> (Value, Commitment) {
    let (holder_seeds, imported): (Vec<_>, Vec<_>) =
        holders.iter().map(|&(s, fill)| holder_key(s, fill)).unzip();
    let c = checked_commitment_with(&RustCryptoBackend, address, seed, key_set, &imported).unwrap();
    let holders: Vec<Value> = imported
        .iter()
        .zip(&holder_seeds)
        .map(|(k, holder_seed)| {
            json!({
                "scheme_id": k.scheme.to_string(),
                "key_index": k.key_index,
                "holder_keygen_seed": hex::encode(holder_seed),
            })
        })
        .collect();
    let key_file = KeyFile::from_commitment(&c);
    assert_eq!(KeyFile::from_json(&key_file.to_json()).unwrap(), key_file);
    let vector = json!({
        "name": name,
        "wallet": hex::encode(address),
        "wallet_base58": Address::new_from_array(address).to_string(),
        "wallet_seed_known": seed.is_some(),
        "imported_keys": holders,
        "commitment": commitment_json(&c, seed),
        "key_file": serde_json::to_value(&key_file).unwrap(),
    });
    (vector, c)
}

fn imported_vectors(seed07: &WalletSeed, abandon: &WalletSeed) -> (Value, Value) {
    let default = KeySet::default();
    // One FN-DSA key from an HSM, the rest derived from the seed.
    let (mixed, mixed_c) = imported_vector(
        "seed-07-imported-fn-dsa",
        seed07.address(),
        Some(seed07),
        &default,
        &[(SchemeId::FnDsaR3_512, 0x42)],
    );
    let derived = checked_commitment(&RustCryptoBackend, seed07, &default).unwrap();
    assert_ne!(mixed_c.root(), derived.root());
    for (m, d) in mixed_c.keys.iter().zip(&derived.keys) {
        assert_eq!(m.imported, m.public_key != d.public_key);
    }
    // A wallet whose client cannot read the seed: every key imported, only
    // the address used.
    let (no_seed, _) = imported_vector(
        "abandon-about-all-imported",
        abandon.address(),
        None,
        &default,
        &[
            (SchemeId::MlDsa44, 0x43),
            (SchemeId::FnDsaR3_512, 0x44),
            (SchemeId::SlhDsaSha2_128s, 0x45),
        ],
    );
    let key_files = key_file_vectors(&mixed["key_file"], abandon);
    (json!([mixed, no_seed]), key_files)
}

/// The valid key file of a commitment with derived and imported keys, and
/// broken copies of it that a client must reject.
fn key_file_vectors(valid: &Value, other: &WalletSeed) -> Value {
    let mut flipped = valid.clone();
    flipped["keys"][1]["imported"] = json!(false);
    let mut no_flag = valid.clone();
    no_flag["keys"][0]
        .as_object_mut()
        .unwrap()
        .remove("imported");
    let mut extra = valid.clone();
    extra["proof"] = json!([]);
    let mut reordered = valid.clone();
    reordered["keys"].as_array_mut().unwrap().swap(0, 1);
    let mut short_key = valid.clone();
    short_key["keys"][2]["publicKey"] =
        json!(&valid["keys"][2]["publicKey"].as_str().unwrap()[4..]);
    let mut relabeled = valid.clone();
    relabeled["wallet"] = json!(Address::new_from_array(other.address()).to_string());
    let mut format = valid.clone();
    format["format"] = json!("solana-pq-key-registry/v2/keys");
    let accepted = [
        ("as written by keygen", valid),
        ("`imported` flipped: the flag is not committed", &flipped),
    ];
    let rejected = [
        ("`imported` missing", no_flag),
        ("unknown field", extra),
        ("keys out of canonical order", reordered),
        ("public key 3 bytes short", short_key),
        ("relabeled for another wallet: root mismatch", relabeled),
        ("unknown format", format),
    ];
    let accepted: Vec<Value> = accepted
        .iter()
        .map(|(why, f)| {
            KeyFile::from_json(&f.to_string()).unwrap();
            json!({"why": why, "key_file": f})
        })
        .collect();
    let rejected: Vec<Value> = rejected
        .iter()
        .map(|(why, f)| {
            assert!(KeyFile::from_json(&f.to_string()).is_err(), "{why}");
            json!({"why": why, "key_file": f})
        })
        .collect();
    json!({"format": KEY_FILE_FORMAT, "valid": accepted, "invalid": rejected})
}

/// Passphrase locks, with every intermediate value. The Argon2id secret is
/// computed here from the spec, independently of `LockSecret`.
fn passphrase_lock_vector(
    wallet: &[u8; 32],
    passphrase: &str,
    nfkc: &str,
    nonces: &[LockNonce],
) -> Value {
    use unicode_normalization::UnicodeNormalization;
    assert_eq!(passphrase.nfkc().collect::<String>(), nfkc);
    let salt = [&tag_len(PASSPHRASE_SALT)[..], PASSPHRASE_SALT, wallet].concat();
    let (m, t, p) = PASSPHRASE_PARAMS;
    let params = argon2::Params::new(m, t, p, Some(32)).unwrap();
    let mut secret = [0u8; 32];
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(nfkc.as_bytes(), &salt, &mut secret)
        .unwrap();
    let lock_secret = LockSecret::from_passphrase(passphrase, wallet).unwrap();
    let locks: Vec<Value> = nonces
        .iter()
        .map(|nonce| {
            let unlock = lock_secret.unlock(nonce);
            assert_eq!(lock_secret.lock(nonce), lock_of(&unlock));
            json!({
                "lock_nonce": hex::encode(nonce),
                "unlock": hex::encode(*unlock),
                "lock": hex::encode(lock_secret.lock(nonce)),
            })
        })
        .collect();
    json!({
        "wallet": hex::encode(wallet),
        "wallet_base58": Address::new_from_array(*wallet).to_string(),
        "passphrase": passphrase,
        "passphrase_nfkc_utf8": hex::encode(nfkc.as_bytes()),
        "argon2id": {"m_cost_kib": m, "t_cost": t, "lanes": p, "version": "0x13", "output_len": 32},
        "argon2id_salt": hex::encode(&salt),
        "secret": hex::encode(secret),
        "prk": prk_hex(&secret),
        "locks": locks,
    })
}

fn passphrase_lock_vectors(seed07: &WalletSeed, abandon: &WalletSeed, nonce: LockNonce) -> Value {
    // Seven words, ASCII: NFKC changes nothing.
    let ascii = "glide umpire tavern oyster cosmic ladle saffron";
    // NFKC folds the ligature, the full-width letter and the decomposed é.
    let unicode = "\u{fb01}ve \u{ff21}pples cafe\u{301} r\u{e9}sum\u{e9}";
    json!([
        passphrase_lock_vector(&seed07.address(), ascii, ascii, &[nonce, [0xff; 16]]),
        passphrase_lock_vector(
            &abandon.address(),
            unicode,
            "five Apples caf\u{e9} r\u{e9}sum\u{e9}",
            &[nonce],
        ),
    ])
}

fn tags() -> Value {
    let all = [
        "solana-pq-key-registry/v1/master",
        "solana-pq-key-registry/v1/keygen",
        "solana-pq-key-registry/v1/unlock",
        "solana-pq-key-registry/v1/lock",
        "solana-pq-key-registry/v1/leaf",
        "solana-pq-key-registry/v1/node",
        "solana-pq-key-registry/v1/root",
        "solana-pq-key-registry/v1/passphrase",
    ];
    all.iter()
        .map(|t| {
            let encoded = [&tag_len(t.as_bytes())[..], t.as_bytes()].concat();
            json!({"tag": t, "encoded": hex::encode(encoded)})
        })
        .collect()
}

fn build() -> Value {
    let nonce_count: LockNonce = core::array::from_fn(|i| i as u8);
    let default = KeySet::default();
    let every_scheme = KeySet::uniform(&SchemeId::ALL, 1).unwrap();
    let full_tree: KeySet = "0x0101=1,0x0201=1,0x0301=30".parse().unwrap();
    let seed07 = WalletSeed::new([7; 32]);
    let abandon = WalletSeed::new(hex32(MNEMONIC_SEED));
    let (imported, key_files) = imported_vectors(&seed07, &abandon);
    json!({
        "description": "Test vectors for docs/PROTOCOL.md (v1), generated and checked by clients/keys/tests/protocol_vectors.rs. Byte strings are lowercase hex; integers inside hashed data are little-endian as in the spec.",
        "tags": tags(),
        "empty_tree": empty_tree(),
        "self_check_message": String::from_utf8(SELF_CHECK_MESSAGE.to_vec()).unwrap(),
        "key_sets": key_set_vectors(),
        "wallets": [
            wallet_vector(
                "seed-07",
                [7; 32],
                json!({"wallet_seed": "32 bytes of 0x07"}),
                &[default.clone(), every_scheme, full_tree],
                &[nonce_count, [0xff; 16]],
            ),
            wallet_vector(
                "abandon-about",
                hex32(MNEMONIC_SEED),
                json!({
                    "mnemonic": MNEMONIC,
                    "bip39_passphrase": "",
                    "derivation_path": MNEMONIC_PATH,
                }),
                &[default],
                &[nonce_count],
            ),
        ],
        "imported": imported,
        "passphrase_locks": passphrase_lock_vectors(&seed07, &abandon, nonce_count),
        "key_files": key_files,
    })
}

#[test]
fn protocol_vectors_match_the_code() {
    let expected = build();
    if std::env::var_os("PQ_KEY_REGISTRY_WRITE_VECTORS").is_some() {
        let text = serde_json::to_string_pretty(&expected).unwrap() + "\n";
        std::fs::write(PATH, text).unwrap();
        return;
    }
    let actual: Value = serde_json::from_str(VECTORS).unwrap();
    assert!(
        actual == expected,
        "{PATH} is out of date; see this file's docs to regenerate it"
    );
}

/// Anchors the file to values recorded elsewhere, so regenerating it cannot
/// silently change them.
#[test]
fn protocol_vectors_agree_with_recorded_values() {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let seed07 = &v["wallets"][0];
    // clients/keys/src/derive.rs `vectors`, computed independently in Python.
    assert_eq!(
        seed07["wallet"],
        "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c"
    );
    assert_eq!(
        seed07["commitments"][0]["keys"][0]["keygen_seed"],
        "7581ba9ff3fc0791b0f53b2ea30c649d445fd05d8897026811f0c653fb76b7db"
    );
    assert_eq!(
        seed07["locks"][0]["lock"],
        "9a08104f66c8bfdc4b2ef92710cdcaa9ceaeb68ecaf6e0bdb402f21cf4df69ae"
    );
    // interface/src/merkle.rs `hashes_use_length_prefixed_tags`.
    assert_eq!(
        v["empty_tree"][1],
        "18eec22946d429680b2888948213af05560bfbd60004f0f9e64f4d78e3baa7dc"
    );
    // docs/PROTOCOL.md: the default key set's encoding.
    assert_eq!(
        seed07["commitments"][0]["key_set_encoded"],
        "03010101010201010301"
    );
    // cli/src/main.rs `mnemonic_to_root_vector`.
    let abandon = &v["wallets"][1];
    assert_eq!(
        abandon["wallet_base58"],
        "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"
    );
    let root = hex::decode(abandon["commitments"][0]["root"].as_str().unwrap()).unwrap();
    use base64::Engine;
    assert_eq!(
        base64::engine::general_purpose::STANDARD.encode(root),
        "6N1aOfrehWgbhKtEpKh4l4RdCbKB9EuUz4fcudR44uU="
    );
}
