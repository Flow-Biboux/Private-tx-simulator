//! End to end on Token-2022 (the real program ELF bundled in LiteSVM):
//! a confidential deposit and apply-pending, simulated locally, balances
//! decrypted with the owner's keys. No network, no proof server.

use private_tx_sim::{
    ct::CtKeys,
    fixtures::{mint_account, token_account, DECIMALS},
    Fork,
};
use solana_address::Address;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_zk_sdk::encryption::{auth_encryption::AeKey, elgamal::ElGamalKeypair};
use spl_token_2022_interface::{
    extension::confidential_transfer::instruction as ct_ix, ID as TOKEN_2022,
};

struct Setup {
    fork: Fork,
    owner: Keypair,
    mint: Address,
    account: Address,
    keys: CtKeys,
}

fn setup() -> Setup {
    let mut fork = Fork::new();
    let owner = Keypair::new();
    fork.svm.airdrop(&owner.pubkey(), 1_000_000_000).unwrap();
    let keys = CtKeys { elgamal: ElGamalKeypair::new_rand(), ae: AeKey::new_rand() };
    let mint = Address::new_unique();
    let account = Address::new_unique();
    fork.set_account(mint, mint_account(&owner.pubkey())).unwrap();
    fork.set_account(account, token_account(&mint, &owner.pubkey(), &keys, 1_000)).unwrap();
    Setup { fork, owner, mint, account, keys }
}

fn tx(s: &Setup, ix: solana_instruction::Instruction) -> Transaction {
    let msg = Message::new(&[ix], Some(&s.owner.pubkey()));
    Transaction::new(&[&s.owner], msg, s.fork.svm.latest_blockhash())
}

#[test]
fn decrypts_a_fresh_confidential_account() {
    let s = setup();
    let data = s.fork.svm.get_account(&s.account).unwrap().data;
    let b = s.keys.decrypt(&data).unwrap();
    assert_eq!((b.public, b.pending, b.available), (1_000, 0, 0));
}

#[test]
fn simulated_deposit_shows_decrypted_pending_balance_and_commits_nothing() {
    let s = setup();
    let ix = ct_ix::deposit(&TOKEN_2022, &s.account, &s.mint, 400, DECIMALS, &s.owner.pubkey(), &[])
        .unwrap();
    let report = s.fork.simulate(tx(&s, ix));
    assert!(report.success, "{:?}\n{:#?}", report.error, report.logs);
    assert!(report.compute_units > 0);

    let d = s.keys.delta(&report, &s.account).unwrap();
    assert_eq!(d.before.public, 1_000);
    assert_eq!(d.after.public, 600);
    assert_eq!(d.before.pending, 0);
    assert_eq!(d.after.pending, 400);
    assert_eq!(d.after.pending_credits, 1);
    assert_eq!(d.change(), (-400, 400, 0));

    // Simulation is read-only: the fork still holds the pre-state.
    let data = s.fork.svm.get_account(&s.account).unwrap().data;
    assert_eq!(s.keys.decrypt(&data).unwrap().pending, 0);
}

#[test]
fn simulated_apply_pending_moves_pending_to_available() {
    let mut s = setup();
    let ix = ct_ix::deposit(&TOKEN_2022, &s.account, &s.mint, 400, DECIMALS, &s.owner.pubkey(), &[])
        .unwrap();
    let t = tx(&s, ix);
    s.fork.svm.send_transaction(t).unwrap();
    s.fork.svm.expire_blockhash();

    let new_available = bytemuck::cast(s.keys.ae.encrypt(400).to_bytes());
    let ix = ct_ix::apply_pending_balance(&TOKEN_2022, &s.account, 1, &new_available, &s.owner.pubkey(), &[])
        .unwrap();
    let report = s.fork.simulate(tx(&s, ix));
    assert!(report.success, "{:?}\n{:#?}", report.error, report.logs);
    let d = s.keys.delta(&report, &s.account).unwrap();
    assert_eq!((d.before.pending, d.before.available), (400, 0));
    assert_eq!((d.after.pending, d.after.available), (0, 400));
}

#[test]
fn wrong_key_cannot_read_the_balance() {
    let s = setup();
    let stranger = CtKeys { elgamal: ElGamalKeypair::new_rand(), ae: AeKey::new_rand() };
    let data = s.fork.svm.get_account(&s.account).unwrap().data;
    assert!(stranger.decrypt(&data).is_err());
}

#[test]
fn failing_tx_is_reported_not_panicked() {
    let s = setup();
    // Deposit more than the public balance.
    let ix = ct_ix::deposit(&TOKEN_2022, &s.account, &s.mint, 5_000, DECIMALS, &s.owner.pubkey(), &[])
        .unwrap();
    let report = s.fork.simulate(tx(&s, ix));
    assert!(!report.success);
    assert!(report.error.is_some());
    assert!(!report.logs.is_empty());
}
