//! THE test: shield SPL tokens, then a SHIELDED TOKEN TRANSFER between two
//! users, simulated locally with decrypted pre/post balances for the sender
//! AND the recipient, plus the failing case (transfer more than shielded).
//!
//! Runs with the simulation pool binary and `SimProver` (no ZK proof; see
//! `src/simvk.rs`): everything else in the real pool program executes.
use std::path::Path;

use private_tx_sim::{
    simprover::SimProver,
    spp::SppFork,
    spp_private::{Asset, Shielded, Target},
};
use solana_keypair::Keypair;
use solana_signer::Signer;
use spr_keypair::ShieldedKeypair;

const SOL: u64 = 1_000_000_000;

fn sim_elf() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/shielded_pool_program.sim.so")
}

struct Spl {
    fork: SppFork,
    alice: Keypair,
    bob: ShieldedKeypair,
    mint: solana_pubkey::Pubkey,
}

/// alice: 1000 tokens, 800 of them shielded, 200 public. bob: nothing.
fn spl_world() -> Spl {
    let mut fork = SppFork::new(&sim_elf()).expect("fork");
    let alice = Keypair::new();
    let alice_sh = ShieldedKeypair::from_keypair(&alice).unwrap();
    let bob = ShieldedKeypair::from_keypair(&Keypair::new()).unwrap();
    fork.fund(&alice.pubkey(), 10 * SOL).unwrap();
    let mint = fork.create_spl_asset().unwrap();
    let tok = fork.fund_tokens(&mint, &alice.pubkey(), 1_000).unwrap();
    fork.commit_shield_spl(&alice, &mint, &tok, 800, &alice_sh).unwrap();
    Spl { fork, alice, bob, mint }
}

#[test]
fn spl_shielded_transfer_between_two_users() {
    let w = spl_world();
    let r = w
        .fork
        .simulate_private(
            &w.alice,
            Asset::Spl(w.mint),
            300,
            Target::Shielded { recipient: &w.bob, view_as_recipient: true },
            SimProver,
        )
        .expect("simulate");
    println!(
        "CU {}  alice {:?} -> {:?}   bob {:?} -> {:?}",
        r.sim.compute_units, r.sender_before, r.sender_after, r.recipient_before, r.recipient_after
    );
    assert!(r.sim.success, "{:?} {:?}", r.sim.error, r.sim.logs);
    assert_eq!(r.sender_before.amount, 800);
    assert_eq!(r.sender_after.unwrap().amount, 500, "alice keeps 800 - 300");
    assert_eq!(r.recipient_before.unwrap().amount, 0);
    assert_eq!(r.recipient_after.unwrap().unwrap().amount, 300, "bob receives 300");
}

#[test]
fn spl_transfer_more_than_shielded_is_caught_before_sending() {
    let w = spl_world();
    // alice holds 1000 tokens in total, but only 800 are shielded
    let err = w
        .fork
        .simulate_private(
            &w.alice,
            Asset::Spl(w.mint),
            900,
            Target::Shielded { recipient: &w.bob, view_as_recipient: true },
            SimProver,
        )
        .expect_err("900 > 800 shielded");
    println!("failing case: {err}");
}

#[test]
fn sol_shielded_transfer_between_two_users() {
    let mut fork = SppFork::new(&sim_elf()).unwrap();
    let alice = Keypair::new();
    let alice_sh = ShieldedKeypair::from_keypair(&alice).unwrap();
    let bob = ShieldedKeypair::from_keypair(&Keypair::new()).unwrap();
    fork.fund(&alice.pubkey(), 10 * SOL).unwrap();
    fork.commit_shield(&alice, 2 * SOL, &alice_sh).unwrap();
    let r = fork
        .simulate_private(
            &alice,
            Asset::Sol,
            SOL / 2,
            Target::Shielded { recipient: &bob, view_as_recipient: true },
            SimProver,
        )
        .unwrap();
    assert!(r.sim.success, "{:?} {:?}", r.sim.error, r.sim.logs);
    assert_eq!(r.sender_after.unwrap().amount, 2 * SOL - SOL / 2);
    assert_eq!(r.recipient_after.unwrap().unwrap().amount, SOL / 2);
    let _: Shielded = r.sender_before;
}

/// The real (unpatched) pool binary rejects a simulation proof: the proof check
/// is live, and a simulation can never produce a spendable transaction.
#[test]
fn real_pool_binary_rejects_simulation_proofs() {
    let real = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/shielded_pool_program.so");
    let mut fork = SppFork::new(&real).unwrap();
    let alice = Keypair::new();
    let alice_sh = ShieldedKeypair::from_keypair(&alice).unwrap();
    let bob = ShieldedKeypair::from_keypair(&Keypair::new()).unwrap();
    fork.fund(&alice.pubkey(), 10 * SOL).unwrap();
    fork.commit_shield(&alice, 2 * SOL, &alice_sh).unwrap();
    let r = fork
        .simulate_private(
            &alice,
            Asset::Sol,
            SOL / 2,
            Target::Shielded { recipient: &bob, view_as_recipient: false },
            SimProver,
        )
        .unwrap();
    println!("real binary: success={} error={:?}", r.sim.success, r.sim.error);
    assert!(!r.sim.success, "the real verifying key must reject a forged proof");
}

#[test]
fn spl_unshield_to_public_token_account() {
    let mut w = spl_world();
    let dest_owner = Keypair::new().pubkey();
    let ata = w.fork.create_ata(&w.mint, &dest_owner).unwrap();
    let r = w
        .fork
        .simulate_private(&w.alice, Asset::Spl(w.mint), 250, Target::Public(dest_owner), SimProver)
        .expect("simulate");
    println!(
        "CU {} shielded {:?} -> {:?}; public tokens at {ata}: {:?} -> {:?}",
        r.sim.compute_units, r.sender_before, r.sender_after, r.public_before, r.public_after
    );
    assert!(r.sim.success, "{:?} {:?}", r.sim.error, r.sim.logs);
    assert_eq!(r.public_before, Some(0));
    assert_eq!(r.public_after, Some(250));
    assert_eq!(r.sender_after.unwrap().amount, 550);
}

#[test]
fn sol_unshield_to_public_account() {
    let mut fork = SppFork::new(&sim_elf()).unwrap();
    let alice = Keypair::new();
    let alice_sh = ShieldedKeypair::from_keypair(&alice).unwrap();
    fork.fund(&alice.pubkey(), 10 * SOL).unwrap();
    fork.commit_shield(&alice, 2 * SOL, &alice_sh).unwrap();
    let dest = Keypair::new().pubkey();
    let r = fork
        .simulate_private(&alice, Asset::Sol, SOL, Target::Public(dest), SimProver)
        .unwrap();
    assert!(r.sim.success, "{:?} {:?}", r.sim.error, r.sim.logs);
    assert_eq!(r.public_after.unwrap() - r.public_before.unwrap(), SOL);
    assert_eq!(r.sender_after.unwrap().amount, SOL);
}
