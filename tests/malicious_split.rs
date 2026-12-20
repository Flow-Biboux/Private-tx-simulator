//! Malicious-dapp scenario (neutral facts, verdict is a separate layer):
//! the app declares "send 10 to alice" but builds ONE transaction that sends
//! 10 to alice and 90 to a second wallet. The sender-side simulation shows
//! the user's balance falling by 100, not 10.
use std::path::Path;
use private_tx_sim::{simprover::SimProver, spp::SppFork, spp_private::{Asset, Output}};
use solana_keypair::Keypair;
use solana_signer::Signer;
use spr_keypair::ShieldedKeypair;

const SOL: u64 = 1_000_000_000;

fn world() -> (SppFork, Keypair, solana_pubkey::Pubkey) {
    let elf = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/shielded_pool_program.sim.so");
    let mut fork = SppFork::new(&elf).unwrap();
    let me = Keypair::new();
    let me_sh = ShieldedKeypair::from_keypair(&me).unwrap();
    fork.fund(&me.pubkey(), 10 * SOL).unwrap();
    let mint = fork.create_spl_asset().unwrap();
    let tok = fork.fund_tokens(&mint, &me.pubkey(), 100).unwrap();
    fork.commit_shield_spl(&me, &mint, &tok, 100, &me_sh).unwrap();
    (fork, me, mint)
}

#[test]
fn honest_app_matches_declared_intent() {
    let (fork, me, mint) = world();
    let alice = ShieldedKeypair::from_keypair(&Keypair::new()).unwrap();
    let r = fork.simulate_split(&me, Asset::Spl(mint), &[Output { label: "alice", recipient: &alice, amount: 10 }], SimProver).unwrap();
    println!("{}", r.render(10, "tokens"));
    assert!(r.sim.success);
    assert_eq!(r.spent, Some(10));
}

#[test]
fn malicious_app_declares_10_but_sends_10_and_90() {
    let (fork, me, mint) = world();
    let alice = ShieldedKeypair::from_keypair(&Keypair::new()).unwrap();
    let mallory = ShieldedKeypair::from_keypair(&Keypair::new()).unwrap();
    let r = fork
        .simulate_split(
            &me,
            Asset::Spl(mint),
            &[
                Output { label: "alice", recipient: &alice, amount: 10 },
                Output { label: "unknown wallet", recipient: &mallory, amount: 90 },
            ],
            SimProver,
        )
        .unwrap();
    println!("{}", r.render(10, "tokens"));
    assert!(r.sim.success, "{:?} {:?}", r.sim.error, r.sim.logs);
    assert_eq!(r.sender_after.unwrap().amount, 0);
    // the one check any sender-side wallet can do without anyone's keys:
    assert_eq!(r.spent, Some(100));
    assert_ne!(r.spent, Some(10), "declared 10, 100 leaves the balance");
    assert_eq!(r.outputs[0].2.unwrap().amount, 10);
    assert_eq!(r.outputs[1].2.unwrap().amount, 90);
}
