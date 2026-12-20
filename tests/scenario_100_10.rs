//! Scenario: shield 100 tokens, then send 10 to alice and show the
//! FULL simulation. Then chain more transfers from the resulting state.
//!
//! The report only states facts. Deciding whether the effects are what the
//! user wanted (or malicious) is a separate layer on top of this output.
//! Runs on a local fork with the simulation pool binary (no ZK proof).
use std::path::Path;

use private_tx_sim::{
    simprover::SimProver,
    spp::SppFork,
    spp_private::{Asset, Target},
};
use solana_keypair::Keypair;
use solana_signer::Signer;
use spr_keypair::ShieldedKeypair;

const SOL: u64 = 1_000_000_000;

#[test]
fn shield_100_then_send_10_to_alice_then_more() {
    let elf = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/shielded_pool_program.sim.so");
    let mut fork = SppFork::new(&elf).expect("fork");
    let me = Keypair::new();
    let me_sh = ShieldedKeypair::from_keypair(&me).unwrap();
    let alice = ShieldedKeypair::from_keypair(&Keypair::new()).unwrap();
    let carol = ShieldedKeypair::from_keypair(&Keypair::new()).unwrap();
    fork.fund(&me.pubkey(), 10 * SOL).unwrap();
    let mint = fork.create_spl_asset().unwrap();
    let tok = fork.fund_tokens(&mint, &me.pubkey(), 100).unwrap();
    fork.commit_shield_spl(&me, &mint, &tok, 100, &me_sh).unwrap();

    // step 1: send 10 to alice
    let r1 = fork
        .simulate_and_apply(
            &me,
            Asset::Spl(mint),
            10,
            Target::Shielded { recipient: &alice, view_as_recipient: true },
            SimProver,
        )
        .expect("step 1");
    println!("--- step 1: send 10 to alice\n{}", r1.render("tokens"));
    assert!(r1.sim.success, "{:?} {:?}", r1.sim.error, r1.sim.logs);
    assert_eq!(r1.sender_before.amount, 100);
    assert_eq!(r1.sender_after.unwrap().amount, 90);
    assert_eq!(r1.recipient_before.unwrap().amount, 0);
    assert_eq!(r1.recipient_after.unwrap().unwrap().amount, 10);

    // step 2: second transfer starts from the state left by step 1
    let r2 = fork
        .simulate_and_apply(
            &me,
            Asset::Spl(mint),
            25,
            Target::Shielded { recipient: &carol, view_as_recipient: true },
            SimProver,
        )
        .expect("step 2");
    println!("--- step 2: send 25 to carol\n{}", r2.render("tokens"));
    assert_eq!(r2.sender_before.amount, 90);
    assert_eq!(r2.sender_after.unwrap().amount, 65);
    assert_eq!(r2.recipient_after.unwrap().unwrap().amount, 25);

    // step 3: alice again, plus a failing step (more than is left)
    let r3 = fork
        .simulate_and_apply(
            &me,
            Asset::Spl(mint),
            5,
            Target::Shielded { recipient: &alice, view_as_recipient: true },
            SimProver,
        )
        .expect("step 3");
    println!("--- step 3: send 5 to alice\n{}", r3.render("tokens"));
    assert_eq!(r3.sender_after.unwrap().amount, 60);
    assert_eq!(r3.recipient_before.unwrap().amount, 10, "alice already holds 10");
    assert_eq!(r3.recipient_after.unwrap().unwrap().amount, 15);

    let too_much = fork.simulate_private(
        &me,
        Asset::Spl(mint),
        61,
        Target::Shielded { recipient: &alice, view_as_recipient: true },
        SimProver,
    );
    println!("--- step 4: send 61 (only 60 left): {:?}", too_much.as_ref().err());
    assert!(too_much.is_err(), "61 > 60 must be caught before sending");
}
