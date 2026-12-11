//! The connection and signers of an on-chain command.

use {
    crate::{
        chain::{Client, NetArgs, SignerArgs},
        wallet::WalletArgs,
    },
    solana_keypair::Keypair,
    solana_pq_key_registry_keygen::derive::WalletSeed,
    solana_signer::Signer,
};

/// The connection and signers of an on-chain command.
pub(crate) struct Session {
    pub(crate) client: Client,
    pub(crate) wallet: Keypair,
    /// The seed of `wallet`.
    pub(crate) seed: WalletSeed,
    pub(crate) payer: Option<Keypair>,
}

impl Session {
    /// Loads the signers, connects, and prints the wallet and its registry.
    pub(crate) fn open(
        net: &NetArgs,
        wallet: &WalletArgs,
        signer: &SignerArgs,
    ) -> Result<Self, String> {
        let wallet = wallet.keypair()?;
        let payer = signer.fee_payer()?;
        let client = Client::new(net)?;
        println!("wallet:   {}", wallet.pubkey());
        println!("registry: {}", client.registry_address(&wallet.pubkey()));
        Ok(Self {
            client,
            seed: WalletSeed::from_keypair(&wallet),
            wallet,
            payer,
        })
    }
}
