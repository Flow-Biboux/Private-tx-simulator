//! Helius Privacy: simulate a shield locally, decrypt shielded balance before/after.
use std::path::Path;

use solana_keypair::Keypair;
use solana_signer::Signer;
use spr_keypair::ShieldedKeypair;
use private_tx_sim::spp::SppFork;

const SOL: u64 = 1_000_000_000;

fn elf() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/shielded_pool_program.so")
}

#[test]
fn shield_simulation_shows_decrypted_before_after() {
    let mut fork = SppFork::new(&elf()).expect("fork");
    let user = Keypair::new();
    let owner = ShieldedKeypair::from_keypair(&Keypair::new()).expect("keys");
    fork.fund(&user.pubkey(), 10 * SOL).unwrap();
    fork.commit_shield(&user, SOL, &owner).expect("seed history");

    let r = fork.simulate_shield(&user, SOL / 2, &owner).expect("sim");
    assert!(r.sim.success, "{:?} {:?}", r.sim.error, r.sim.logs);
    let after = r.after.expect("after");
    println!("CU {} before {:?} after {:?}", r.sim.compute_units, r.before, after);
    assert_eq!(r.before.shielded_lamports, SOL);
    assert_eq!(after.shielded_lamports, SOL + SOL / 2);
    assert!(after.public_lamports < r.before.public_lamports - SOL / 2 + 1);
    // read-only: simulating again gives the same answer, history unchanged
    let r2 = fork.simulate_shield(&user, SOL / 2, &owner).unwrap();
    assert_eq!(r2.before, r.before);
}

#[test]
fn shield_more_than_owned_fails_before_sending() {
    let mut fork = SppFork::new(&elf()).expect("fork");
    let user = Keypair::new();
    let owner = ShieldedKeypair::from_keypair(&Keypair::new()).expect("keys");
    fork.fund(&user.pubkey(), SOL).unwrap();
    let r = fork.simulate_shield(&user, 5 * SOL, &owner).expect("sim");
    assert!(!r.sim.success);
    println!("ERR {:?}", r.sim.error);
    assert!(r.sim.error.as_deref().unwrap_or("").contains("Instruction") || r.sim.error.as_deref().unwrap_or("").contains("Insufficient"), "{:?}", r.sim.error);
    assert!(r.after.is_none());
}

#[test]
fn spl_shield_simulation_predicts_token_units() {
    let mut fork = SppFork::new(&elf()).expect("fork");
    let user = Keypair::new();
    let owner = ShieldedKeypair::from_keypair(&Keypair::new()).expect("keys");
    fork.fund(&user.pubkey(), 10 * SOL).unwrap();
    let mint = fork.create_spl_asset().expect("mint + registry");
    let tok = fork.fund_tokens(&mint, &user.pubkey(), 1_000).expect("tokens");
    // earlier confirmed shield of 300 tokens
    fork.commit_shield_spl(&user, &mint, &tok, 300, &owner).expect("seed");

    let r = fork
        .simulate_shield_spl(&user, &mint, &tok, 250, &owner)
        .expect("sim");
    assert!(r.sim.success, "{:?} {:?}", r.sim.error, r.sim.logs);
    let (b, a) = r.spl.expect("spl report");
    let a = a.expect("after");
    println!("CU {} before {b:?} after {a:?}", r.sim.compute_units);
    assert_eq!(b.public_amount, 700);
    assert_eq!(b.shielded_amount, 300);
    assert_eq!(a.public_amount, 450);
    assert_eq!(a.shielded_amount, 550);
    assert_eq!(a.notes, b.notes + 1);
    // read-only
    let r2 = fork.simulate_shield_spl(&user, &mint, &tok, 250, &owner).unwrap();
    assert_eq!(r2.spl.unwrap().0, b);
}

#[test]
fn spl_shield_more_than_public_balance_fails() {
    let mut fork = SppFork::new(&elf()).expect("fork");
    let user = Keypair::new();
    let owner = ShieldedKeypair::from_keypair(&Keypair::new()).expect("keys");
    fork.fund(&user.pubkey(), 10 * SOL).unwrap();
    let mint = fork.create_spl_asset().expect("mint");
    let tok = fork.fund_tokens(&mint, &user.pubkey(), 100).expect("tokens");
    let r = fork.simulate_shield_spl(&user, &mint, &tok, 500, &owner).expect("sim");
    assert!(!r.sim.success);
    assert!(r.spl.unwrap().1.is_none());
}
