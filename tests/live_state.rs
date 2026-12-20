//! Same simulation on top of the REAL devnet protocol config and asset counter (dumped with
//! scripts/dump_state.py). The live tree account is NOT loaded yet: the pool
//! rejects it (7001) for harness-built shields; open item.
use std::path::Path;

use private_tx_sim::spp::SppFork;
use solana_keypair::Keypair;
use solana_signer::Signer;
use spr_keypair::ShieldedKeypair;

const SOL: u64 = 1_000_000_000;

#[test]
fn shield_simulation_on_live_devnet_tree() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut fork = SppFork::new_with_live_state(
        &root.join("fixtures/shielded_pool_program.sim.so"),
        &root.join("fixtures/devnet_state.json"),
        false,
    )
    .expect("fork on live tree");
    let user = Keypair::new();
    let owner = ShieldedKeypair::from_keypair(&Keypair::new()).unwrap();
    fork.fund(&user.pubkey(), 10 * SOL).unwrap();
    let r = fork.simulate_shield(&user, SOL / 2, &owner).expect("sim");
    println!("success={} err={:?}\n{:?}", r.sim.success, r.sim.error, r.sim.logs);
    assert!(r.sim.success, "{:?} {:?}", r.sim.error, r.sim.logs);
    assert_eq!(r.after.unwrap().shielded_lamports, SOL / 2);
}
