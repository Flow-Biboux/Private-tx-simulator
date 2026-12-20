//! Wallet model: only bytes cross from the dapp to the simulator.
use private_tx_sim::spp::SppFork;
use private_tx_sim::simprover::SimProver;
use solana_keypair::Keypair;
use solana_signer::Signer;
use spr_keypair::ShieldedKeypair;
use spr_transaction::{LocalShieldedKeys, SOL_MINT};

const SOL: u64 = 1_000_000_000;
fn elf() -> std::path::PathBuf {
    std::env::var("SPP_SIM_ELF").map(Into::into).unwrap_or_else(|_| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/shielded_pool_program.sim.so"))
}

fn world() -> (SppFork, Keypair, ShieldedKeypair, ShieldedKeypair, ShieldedKeypair) {
    let mut fork = SppFork::new(&elf()).unwrap();
    let alice = Keypair::new();
    let a = ShieldedKeypair::from_keypair(&alice).unwrap();
    let bob = ShieldedKeypair::from_keypair(&Keypair::new()).unwrap();
    let mallory = ShieldedKeypair::from_keypair(&Keypair::new()).unwrap();
    fork.fund(&alice.pubkey(), 10 * SOL).unwrap();
    fork.commit_shield(&alice, 100 * 1_000_000, &a).unwrap();
    (fork, alice, a, bob, mallory)
}

#[test]
fn opaque_honest_transfer_sender_and_recipient_views() {
    let (fork, alice, a, bob, _) = world();
    // dapp side: only bytes come out
    let bytes = fork.dapp_build_transfer_bytes(&alice, SOL_MINT, &[(&bob, 10_000_000)], SimProver).unwrap();
    // wallet side: bytes + keys only
    let ka = LocalShieldedKeys::from_keypair(&a).unwrap();
    let r = fork.simulate_opaque(&bytes, &ka).unwrap();
    println!("{}", r.render());
    assert!(r.sim.success, "{:?}", r.sim.error);
    assert_eq!(r.before[&SOL_MINT], 100_000_000);
    assert_eq!(r.after.as_ref().unwrap()[&SOL_MINT], 90_000_000, "change note back to alice");
    assert_eq!((r.notes_spent, r.notes_received), (1, 1));
    // bob decrypts the same bytes with HIS key
    let kb = LocalShieldedKeys::from_keypair(&bob).unwrap();
    let rb = fork.simulate_opaque(&bytes, &kb).unwrap();
    assert_eq!(rb.after.as_ref().unwrap()[&SOL_MINT], 10_000_000);
}

#[test]
fn opaque_malicious_extra_output_is_visible_without_dapp_params() {
    let (fork, alice, a, bob, mallory) = world();
    // dapp says "10 to bob" but also sends 90 to mallory
    let bytes = fork.dapp_build_transfer_bytes(&alice, SOL_MINT, &[(&bob, 10_000_000), (&mallory, 90_000_000)], SimProver).unwrap();
    let ka = LocalShieldedKeys::from_keypair(&a).unwrap();
    let r = fork.simulate_opaque(&bytes, &ka).unwrap();
    println!("{}", r.render());
    assert_eq!(r.after.as_ref().unwrap().get(&SOL_MINT).copied().unwrap_or(0), 0, "alice ends with 0");
    assert_eq!(r.notes_received, 0);
    assert!(r.outputs_not_decryptable >= 2, "bob's and mallory's outputs are opaque to alice");
}
