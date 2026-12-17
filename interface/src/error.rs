//! Program error codes, surfaced as `ProgramError::Custom(code)`.

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// The registry account does not match `[REGISTRY_SEED, wallet]`.
    InvalidRegistryAddress = 0,
    /// The registry account is already initialized.
    AlreadyInitialized = 1,
    /// The registry account is not initialized.
    Uninitialized = 2,
    /// The root is the zero root.
    ZeroRoot = 3,
    /// The signing wallet is not the one the registry belongs to.
    WalletMismatch = 4,
    /// `Close` was asked to send the lamports to the registry itself.
    InvalidDestination = 5,
    /// The unlock does not hash to the registry's stored lock.
    WrongUnlock = 6,
    /// The lock to store is the zero lock.
    ZeroLock = 7,
    /// `Update` would store the lock it opens, whose unlock it reveals.
    LockReused = 8,
    /// The instruction was invoked through CPI, not as an instruction of the
    /// transaction itself.
    NotTopLevel = 9,
    /// The commitment account does not match
    /// `[COMMIT_SEED, wallet, commit_id]`.
    InvalidCommitAddress = 10,
    /// `Commit` for a lock that already has a commitment.
    CommitAlreadyExists = 11,
    /// `Update` or `Close` without a commitment for the unlock.
    NoCommit = 12,
    /// The commitment was not made with the unlock, or commits to something
    /// else than the instruction does.
    WrongCommit = 13,
    /// The commitment is younger than `MIN_COMMIT_AGE_SLOTS`.
    CommitTooRecent = 14,
    /// A commitment account below the index of the reveal is empty, or was
    /// made with the unlock: the reveal is not for the lock's commitment.
    LowerCommitUsable = 15,
}

impl RegistryError {
    pub const ALL: [RegistryError; 16] = [
        RegistryError::InvalidRegistryAddress,
        RegistryError::AlreadyInitialized,
        RegistryError::Uninitialized,
        RegistryError::ZeroRoot,
        RegistryError::WalletMismatch,
        RegistryError::InvalidDestination,
        RegistryError::WrongUnlock,
        RegistryError::ZeroLock,
        RegistryError::LockReused,
        RegistryError::NotTopLevel,
        RegistryError::InvalidCommitAddress,
        RegistryError::CommitAlreadyExists,
        RegistryError::NoCommit,
        RegistryError::WrongCommit,
        RegistryError::CommitTooRecent,
        RegistryError::LowerCommitUsable,
    ];

    /// The error for a `ProgramError::Custom` code, if it is one of ours.
    pub fn from_u32(code: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|e| *e as u32 == code)
    }
}

impl From<RegistryError> for u32 {
    fn from(e: RegistryError) -> Self {
        e as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_roundtrip() {
        for (i, e) in RegistryError::ALL.into_iter().enumerate() {
            assert_eq!(e as u32, i as u32);
            assert_eq!(RegistryError::from_u32(e as u32), Some(e));
        }
        assert_eq!(
            RegistryError::from_u32(RegistryError::ALL.len() as u32),
            None
        );
    }
}
