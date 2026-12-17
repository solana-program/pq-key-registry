//! `update` and `close` for a wallet whose seed the tool cannot read, with the
//! lock under a passphrase: each is a commitment and then a reveal, and each
//! of the two transactions is signed in two steps. Runs the real binary
//! against a mock JSON-RPC node.

mod common;

use {
    base64::{engine::general_purpose::STANDARD as BASE64, Engine},
    common::*,
    solana_address::Address,
    solana_hash::Hash,
    solana_keypair::{write_keypair_file, Keypair},
    solana_pq_key_registry_interface::{
        commit::{binding_of, commit_id_of, Action, MAX_COMMITS},
        instruction::{CommitData, RegistryInstruction, RevealData},
    },
    solana_signer::Signer,
    std::process::Output,
    wincode::ZeroCopy,
};

/// The action of the `Commit` that was sent last, whose commit ID and
/// binding must be those of `unlock` at `index`.
fn committed_action(f: &Fixture, unlock: &[u8; 32], index: u8) -> Action {
    let (instruction, data) = last_sent(f);
    assert_eq!(instruction, RegistryInstruction::Commit);
    let commit = CommitData::from_bytes(&data).unwrap();
    let action = Action::unpack(&commit.action).unwrap();
    assert_eq!(commit.commit_id, commit_id_of(unlock, index));
    assert_eq!(commit.binding, binding_of(unlock, &action));
    action
}

/// Checks that the transaction sent last is the reveal `instruction` of
/// `unlock` at `index`.
fn assert_revealed(f: &Fixture, instruction: RegistryInstruction, unlock: &[u8; 32], index: u8) {
    let (sent, data) = last_sent(f);
    assert_eq!(sent, instruction);
    let reveal = RevealData::from_bytes(&data).unwrap();
    assert_eq!((reveal.unlock.as_bytes(), reveal.index), (unlock, index));
}

/// Runs `command` with `--sign-only`, signs what it prints with the wallet,
/// and runs it again to send the transaction. Returns the output of the
/// second run.
fn sign_and_send(f: &Fixture, command: fn(&Fixture, &[&str]) -> Output) -> Output {
    let printed = text(&command(f, &["--sign-only"]));
    assert!(printed.contains("not sent"), "{printed}");
    let args = signed(f, &printed);
    let out = command(f, &args.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(out.status.success(), "{}", text(&out));
    out
}

/// `update` first sends a commitment, which holds no unlock, and stops: the
/// wallet signs the reveal in another run. That run finds the commitment,
/// which the mock node is given as the cluster would have it, and sends the
/// unlock and nothing else.
#[test]
fn update_commits_then_reveals_in_two_signed_transactions() {
    let f = Fixture::new("update");
    f.holder_files();
    registered(&f);
    let unlock = unlock(&f);

    let out = sign_and_send(&f, update);
    let printed = text(&out);
    assert!(printed.contains("committed:"), "{printed}");
    assert!(printed.contains("not made yet"), "{printed}");
    assert_eq!(f.rpc.node.0.lock().unwrap().len(), 1);
    let action = committed_action(&f, &unlock, 0);
    assert!(matches!(action, Action::Update { .. }));
    let sent = wincode::serialize(&f.rpc.node.0.lock().unwrap()[0]).unwrap();
    assert!(!sent.windows(32).any(|w| w == unlock));

    // The reveal has no nonce to repeat: it is read from the commitment.
    committed(&f, 0, action, true);
    let printed = text(&update(&f, &["--sign-only"]));
    assert!(printed.contains("already committed"), "{printed}");
    assert!(!printed.contains("lock-nonce"), "{printed}");
    let out = sign_and_send(&f, update);
    assert!(text(&out).contains("updated:"), "{}", text(&out));
    assert_eq!(f.rpc.node.0.lock().unwrap().len(), 2);
    assert_revealed(&f, RegistryInstruction::Update, &unlock, 0);
}

#[test]
fn close_commits_to_its_destination_then_reveals() {
    let f = Fixture::new("close");
    f.holder_files();
    registered(&f);
    let unlock = unlock(&f);
    let wallet = f.wallet.pubkey().to_bytes();

    let out = sign_and_send(&f, close);
    assert!(text(&out).contains("committed:"), "{}", text(&out));
    let action = committed_action(&f, &unlock, 0);
    // The deposit goes to the wallet unless `--destination` says otherwise.
    assert_eq!(
        action,
        Action::Close {
            destination: wallet
        }
    );

    committed(&f, 0, action, true);
    // Another destination than the committed one is refused.
    let elsewhere = Address::new_unique().to_string();
    let out = close(&f, &["--sign-only", "--destination", &elsewhere]);
    assert!(!out.status.success());
    assert!(
        text(&out).contains("already committed to `close`"),
        "{}",
        text(&out)
    );
    let out = sign_and_send(&f, close);
    assert!(text(&out).contains("closed"), "{}", text(&out));
    assert_revealed(&f, RegistryInstruction::Close, &unlock, 0);
}

/// Nothing replaces the commitment of a lock, so a command that wants
/// another change says what is committed, and sends nothing.
#[test]
fn a_committed_lock_takes_no_other_change() {
    let f = Fixture::new("other");
    f.holder_files();
    registered(&f);

    // Committed to `close`: no `update`.
    committed(
        &f,
        0,
        Action::Close {
            destination: [9; 32],
        },
        true,
    );
    let out = update(&f, &["--sign-only"]);
    assert!(!out.status.success());
    assert!(
        text(&out).contains("already committed to `close`"),
        "{}",
        text(&out)
    );

    // Committed to an update to another root: neither `update` with these
    // keys nor `close`.
    committed(
        &f,
        0,
        Action::Update {
            new_root: Hash::new_from_array([9; 32]),
            next_lock_nonce: [8; 16],
            next_lock: Hash::new_from_array([7; 32]),
        },
        true,
    );
    for out in [update(&f, &["--sign-only"]), close(&f, &["--sign-only"])] {
        assert!(!out.status.success());
        let printed = text(&out);
        assert!(
            printed.contains("already committed to an update to the root"),
            "{printed}"
        );
        assert!(printed.contains(&BASE64.encode([9; 32])), "{printed}");
    }
    assert!(f.rpc.node.0.lock().unwrap().is_empty());
}

/// Someone who can sign as the wallet can take a commitment account of the
/// lock before the wallet's `Commit` lands, but not bind it without the
/// unlock. The tool warns, commits at the next index, and reveals there.
#[test]
fn update_commits_above_accounts_made_without_the_unlock() {
    let f = Fixture::new("squat");
    f.holder_files();
    registered(&f);
    let unlock = unlock(&f);
    let junk = Action::Close {
        destination: [9; 32],
    };
    committed(&f, 0, junk.clone(), false);
    committed(&f, 1, junk, false);

    let out = sign_and_send(&f, update);
    let printed = text(&out);
    assert!(printed.contains("warning: 2 of the 16"), "{printed}");
    let action = committed_action(&f, &unlock, 2);

    committed(&f, 2, action, true);
    let out = sign_and_send(&f, update);
    assert!(text(&out).contains("updated:"), "{}", text(&out));
    assert_revealed(&f, RegistryInstruction::Update, &unlock, 2);
    // The reveal shows the accounts below its own.
    let sent = f.rpc.node.0.lock().unwrap();
    let ix = sent.last().unwrap().message.instructions.last().unwrap();
    assert_eq!(ix.accounts.len(), 5);
}

/// With every index taken the lock cannot be used. The tool says so and
/// sends nothing.
#[test]
fn a_lock_with_every_commitment_account_taken_is_reported() {
    let f = Fixture::new("blocked");
    f.holder_files();
    registered(&f);
    for index in 0..MAX_COMMITS {
        let junk = Action::Close {
            destination: [9; 32],
        };
        committed(&f, index, junk, false);
    }
    for out in [update(&f, &["--sign-only"]), close(&f, &["--sign-only"])] {
        assert!(!out.status.success());
        assert!(
            text(&out).contains("were made without its unlock"),
            "{}",
            text(&out)
        );
    }
    assert!(f.rpc.node.0.lock().unwrap().is_empty());
}

/// Without the wallet's signature nothing is sent, for the commitment as for
/// the reveal, and the reveal says that the change is committed.
#[test]
fn a_missing_signature_sends_nothing() {
    let f = Fixture::new("local");
    f.holder_files();
    registered(&f);

    for out in [close(&f, &[]), update(&f, &[])] {
        let printed = text(&out);
        assert!(!out.status.success(), "{printed}");
        assert!(printed.contains("missing signature"), "{printed}");
        assert!(!printed.contains("is committed"), "{printed}");
    }
    committed(
        &f,
        0,
        Action::Close {
            destination: f.wallet.pubkey().to_bytes(),
        },
        true,
    );
    let out = close(&f, &[]);
    let printed = text(&out);
    assert!(!out.status.success(), "{printed}");
    assert!(printed.contains("missing signature"), "{printed}");
    assert!(printed.contains("The change is committed"), "{printed}");
    assert!(f.rpc.node.0.lock().unwrap().is_empty());
}

/// A `--signer` for an address that is signed here would replace a valid
/// signature, so it is refused, and so is the same address twice.
#[test]
fn signer_refuses_an_address_that_is_already_signed() {
    let f = Fixture::new("dup");
    f.holder_files();
    let key_file = f.path("keys.json");
    let payer = Keypair::new();
    write_keypair_file(&payer, f.path("payer.json")).unwrap();
    let fee_payer = f.path("payer.json").display().to_string();
    let hash = Address::new_unique().to_string();
    let sig = payer.sign_message(b"x").to_string();

    let out = register(
        &f,
        &key_file,
        &[
            "--fee-payer",
            &fee_payer,
            "--blockhash",
            &hash,
            "--signer",
            &format!("{}={sig}", payer.pubkey()),
        ],
    );
    assert!(text(&out).contains("already signed"), "{}", text(&out));

    let wallet = f.wallet.pubkey();
    let twice = format!("{wallet}={sig}");
    let out = register(
        &f,
        &key_file,
        &["--blockhash", &hash, "--signer", &twice, "--signer", &twice],
    );
    assert!(text(&out).contains("given twice"), "{}", text(&out));
    assert!(f.rpc.node.0.lock().unwrap().is_empty());
}

/// The lock that is registered now is the one the update opens, so `update`
/// refuses its nonce for the next lock.
#[test]
fn update_refuses_the_current_lock_nonce() {
    let f = Fixture::new("current");
    f.holder_files();
    let current = registered(&f);
    let out = update(
        &f,
        &[
            "--sign-only",
            "--blockhash",
            &Address::new_unique().to_string(),
            "--lock-nonce",
            &BASE64.encode(current),
        ],
    );
    assert!(!out.status.success());
    assert!(text(&out).contains("is the current one"), "{}", text(&out));
}
