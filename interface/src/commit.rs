//! Commitments: how the unlock of the [update lock](crate::lock) is used.
//!
//! An unlock is a bearer secret, and it is public from the moment a
//! transaction that carries it is broadcast. So `Update` and `Close` do not
//! say what to change: they open a commitment that the wallet made earlier,
//! with `Commit`, and that only the holder of the unlock could have made.
//! Whoever reads the unlock from the reveal can do nothing with it but what
//! was committed.
//!
//! ```text
//! commit_id = SHA256(tag(COMMIT_ID_TAG) || unlock || index:u8)
//! binding   = SHA256(tag(COMMIT_TAG) || unlock || action:[81])
//! ```
//!
//! A commitment account is the PDA `[COMMIT_SEED, wallet, commit_id]`. A
//! lock has [`MAX_COMMITS`] of them, numbered by `index` from 0, and nobody
//! can find the address of one before the wallet broadcasts a `Commit` for
//! it. An account stores `binding` and the action in the clear: the reveal
//! needs nothing but the unlock and the index, and a wallet that lost its
//! state reads what it committed from the chain.
//!
//! `Commit` needs only the wallet's signature. Whoever can sign as the
//! wallet, and sees its `Commit` before it lands, can create the account
//! first. They cannot bind it without the unlock, so it opens nothing. The
//! wallet then commits at the next index. The commitment of a lock is the
//! one at the lowest index that was made with the unlock: a reveal shows
//! every account below its own, and each must exist and not be bound to the
//! unlock. Accounts are never replaced, so whoever reads the unlock from a
//! reveal can put nothing in front of the wallet's commitment. An account
//! that was not made with the unlock stays where it is, and its deposit is
//! not refunded: blocking an index costs it.
//!
//! Known limitation: a wallet that is outrun at every index loses `Update`
//! and `Close` for that lock. See "Known limitation" in `docs/PROTOCOL.md`.

use {
    crate::{instruction::RegistryInstruction, lock::LockNonce, tag_len},
    solana_hash::Hash,
    solana_sha256_hasher::hashv,
};

pub const COMMIT_ID_TAG: &[u8] = b"solana-pq-key-registry/v1/commit-id";
pub const COMMIT_TAG: &[u8] = b"solana-pq-key-registry/v1/commit";

/// Seed prefix for commitment PDAs: `[COMMIT_SEED, wallet, commit_id]`.
pub const COMMIT_SEED: &[u8] = b"commit";

/// How many commitment accounts a lock has, at the indexes below this. It
/// is the number of times in a row that someone who can sign as the wallet
/// must outrun its `Commit` to block the lock, and a reveal carries one
/// account per index up to its own, so it is bounded by the transaction
/// size.
pub const MAX_COMMITS: u8 = 16;

/// How many slots a commitment must be older than the `Update` or `Close`
/// that opens it. A reveal is safe only once its commitment is final: until
/// then a fork without it lets whoever read the unlock commit first. The
/// program cannot see finality, so this is no proof of it. It only refuses
/// a commitment and its reveal in one transaction, or a reveal sent right
/// behind its commitment. A client waits for finality itself.
pub const MIN_COMMIT_AGE_SLOTS: u64 = 32;

/// The operations of an [`Action`]: the discriminators of the instructions
/// that reveal them.
const UPDATE: u8 = RegistryInstruction::Update as u8;
const CLOSE: u8 = RegistryInstruction::Close as u8;

/// Encoded length of an [`Action`]: the operation, then 80 bytes of fields.
pub const ACTION_LEN: usize = 81;

/// What a commitment commits to: the change its reveal makes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// `[1, new_root:[32], next_lock_nonce:[16], next_lock:[32]]`. `Update`
    /// replaces the root and the lock with these.
    Update {
        new_root: Hash,
        next_lock_nonce: LockNonce,
        next_lock: Hash,
    },
    /// `[2, destination:[32], zeros:[48]]`. `Close` deletes the registry and
    /// sends its lamports to `destination`.
    Close { destination: [u8; 32] },
}

impl Action {
    /// The discriminator of the instruction that reveals this action.
    pub fn op(&self) -> u8 {
        match self {
            Self::Update { .. } => UPDATE,
            Self::Close { .. } => CLOSE,
        }
    }

    pub fn pack(&self) -> [u8; ACTION_LEN] {
        let mut d = [0u8; ACTION_LEN];
        d[0] = self.op();
        match self {
            Self::Update {
                new_root,
                next_lock_nonce,
                next_lock,
            } => {
                d[1..33].copy_from_slice(new_root.as_ref());
                d[33..49].copy_from_slice(next_lock_nonce);
                d[49..].copy_from_slice(next_lock.as_ref());
            }
            Self::Close { destination } => d[1..33].copy_from_slice(destination),
        }
        d
    }

    /// `None` for an unknown operation, and for a `Close` whose padding is
    /// not zero: an action has one encoding, the one its binding covers.
    pub fn unpack(d: &[u8; ACTION_LEN]) -> Option<Self> {
        let action = match d[0] {
            UPDATE => Self::Update {
                new_root: Hash::new_from_array(d[1..33].try_into().unwrap()),
                next_lock_nonce: d[33..49].try_into().unwrap(),
                next_lock: Hash::new_from_array(d[49..].try_into().unwrap()),
            },
            CLOSE => Self::Close {
                destination: d[1..33].try_into().unwrap(),
            },
            _ => return None,
        };
        (action.pack() == *d).then_some(action)
    }
}

/// The identifier of the commitment account at `index` of the lock that
/// `unlock` opens: a seed of its PDA. It says nothing about the unlock, and
/// only the holder of the unlock knows it before `Commit` is broadcast.
///
/// Takes a raw byte array to allow for proper zeroizing from clients.
pub fn commit_id_of(unlock: &[u8; 32], index: u8) -> Hash {
    hashv(&[&tag_len(COMMIT_ID_TAG), COMMIT_ID_TAG, unlock, &[index]])
}

/// What ties `action` to `unlock`: only the holder of the unlock can compute it,
/// and the reveal checks it, so a commitment made by anyone else opens
/// nothing.
///
/// Takes a raw byte array to allow for proper zeroizing from clients.
pub fn binding_of(unlock: &[u8; 32], action: &Action) -> Hash {
    hashv(&[&tag_len(COMMIT_TAG), COMMIT_TAG, unlock, &action.pack()])
}

/// The commitment PDA of `wallet` for `commit_id`, and its bump:
/// `[COMMIT_SEED, wallet, commit_id]` under `program_id`.
pub fn find_commit_address(
    program_id: &solana_address::Address,
    wallet: &solana_address::Address,
    commit_id: &Hash,
) -> (solana_address::Address, u8) {
    solana_address::Address::derive_program_address(
        &[COMMIT_SEED, wallet.as_ref(), commit_id.as_ref()],
        program_id,
    )
    .expect("a bump seed gives an off-curve address")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn update() -> Action {
        Action::Update {
            new_root: Hash::new_from_array([1; 32]),
            next_lock_nonce: [2; 16],
            next_lock: Hash::new_from_array([3; 32]),
        }
    }

    #[test]
    fn actions_roundtrip_at_their_offsets() {
        let d = update().pack();
        assert_eq!((d[0], d[1], d[33], d[49], d[80]), (1, 1, 2, 3, 3));
        assert_eq!(Action::unpack(&d), Some(update()));

        let close = Action::Close {
            destination: [4; 32],
        };
        let d = close.pack();
        assert_eq!((d[0], d[1], d[32]), (2, 4, 4));
        assert_eq!(d[33..], [0; 48]);
        assert_eq!(Action::unpack(&d), Some(close));
    }

    #[test]
    fn unpack_rejects_unknown_operations_and_padding() {
        for op in [0, 3, 255] {
            let mut d = update().pack();
            d[0] = op;
            assert_eq!(Action::unpack(&d), None);
        }
        let mut d = Action::Close {
            destination: [4; 32],
        }
        .pack();
        d[80] = 1;
        assert_eq!(Action::unpack(&d), None);
    }

    /// Computed independently with Python's `hashlib`.
    #[test]
    fn vectors() {
        let unlock = [0x11u8; 32];
        assert_eq!(
            hex::encode(commit_id_of(&unlock, 0)),
            "f137285017b6bc5ac8cd461cfa012408ddac56a78725aed252f754763c7e4e98"
        );
        assert_eq!(
            hex::encode(commit_id_of(&unlock, 1)),
            "eefb96212fc2d17bc16ec711b5836512ff8c7890845f2e8a6c5b84cca7ab526a"
        );
        assert_eq!(
            hex::encode(binding_of(&unlock, &update())),
            "83a3fca507c835154c9dcffbe9873c7e54222c9b606f0615310d2a3fd8193e92"
        );
        assert_eq!(
            hex::encode(binding_of(
                &unlock,
                &Action::Close {
                    destination: [4; 32]
                }
            )),
            "b698979ca7c1ae8c96ae84efa68a340fb9deff66a9bd5234c33fa53fc926aee2"
        );
    }

    #[test]
    fn the_binding_covers_the_unlock_and_the_action() {
        let unlock = [0x11u8; 32];
        let other = Action::Update {
            new_root: Hash::new_from_array([9; 32]),
            next_lock_nonce: [2; 16],
            next_lock: Hash::new_from_array([3; 32]),
        };
        assert_ne!(binding_of(&unlock, &update()), binding_of(&unlock, &other));
        assert_ne!(
            binding_of(&unlock, &update()),
            binding_of(&[0x12; 32], &update())
        );
        assert_ne!(commit_id_of(&unlock, 0), crate::lock::lock_of(&unlock));
    }
}
