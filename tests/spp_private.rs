//! Private transfer / unshield simulation.
//!
//! The ZK proof needs a prover (Helius TEE prover or a local `zolana`
//! prover server) and its proving keys. Without one reachable, the tests
//! below stop at the prover boundary and show that the witness data (note
//! selection, Merkle and nullifier proofs from the fork) reached it.
//! The `live_*` tests run the whole path and are `#[ignore]` until
//! `ZOLANA_PROVER_URL` points at a prover:
//!
//!   ZOLANA_PROVER_URL=http://127.0.0.1:3001 cargo test --test spp_private -- --ignored --nocapture
use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use private_tx_sim::{
    spp::SppFork,
    spp_private::{Asset, Target},
};
use solana_keypair::Keypair;
use solana_signer::Signer;
use spr_client::{
    prover::{ProveRequest, Prover, Proof, ProverClient},
    ClientError,
};
use spr_keypair::ShieldedKeypair;

const SOL: u64 = 1_000_000_000;

fn elf() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/shielded_pool_program.so")
}

#[derive(Clone, Default)]
struct Recording(Arc<Mutex<Vec<String>>>);

impl Prover for Recording {
    fn prove(&self, request: &dyn ProveRequest) -> Result<Proof, ClientError> {
        let key = request.proving_key()?.name;
        // the body carries the nullifier secret: never keep or print it
        let body_len = request.body()?.len();
        self.0.lock().unwrap().push(format!("{key} body={body_len}B"));
        Err(ClientError::Prover("recording prover: no proof".into()))
    }
}

struct World {
    fork: SppFork,
    alice: Keypair,
    bob: ShieldedKeypair,
}

fn world_sol() -> World {
    let mut fork = SppFork::new(&elf()).expect("fork");
    let alice = Keypair::new();
    let alice_sh = ShieldedKeypair::from_keypair(&alice).expect("alice keys");
    let bob = ShieldedKeypair::from_keypair(&Keypair::new()).expect("bob keys");
    fork.fund(&alice.pubkey(), 10 * SOL).unwrap();
    fork.commit_shield(&alice, 2 * SOL, &alice_sh).expect("seed");
    World { fork, alice, bob }
}

#[test]
fn transfer_reaches_the_prover_with_real_witness_data() {
    let w = world_sol();
    let rec = Recording::default();
    let err = w
        .fork
        .simulate_private(
            &w.alice,
            Asset::Sol,
            SOL / 2,
            Target::Shielded { recipient: &w.bob, view_as_recipient: true },
            rec.clone(),
        )
        .expect_err("no prover reachable, so no proof");
    let seen = rec.0.lock().unwrap().clone();
    println!("prover saw: {seen:?}\nerror: {err}");
    assert!(!seen.is_empty(), "witness assembly should reach the prover: {err}");
    assert!(format!("{err}").contains("no proof"));
}

#[test]
fn spending_more_than_shielded_fails_before_proving() {
    let w = world_sol();
    let rec = Recording::default();
    let err = w
        .fork
        .simulate_private(
            &w.alice,
            Asset::Sol,
            50 * SOL,
            Target::Shielded { recipient: &w.bob, view_as_recipient: false },
            rec.clone(),
        )
        .expect_err("insufficient shielded balance");
    println!("error: {err}");
    assert!(rec.0.lock().unwrap().is_empty(), "no prover call for an unaffordable spend");
}

fn live_prover() -> ProverClient {
    let url = std::env::var("ZOLANA_PROVER_URL").expect("set ZOLANA_PROVER_URL");
    let mut client = ProverClient::new(url);
    // Behind an HTTPS proxy (sandboxes, corporate nets): set ZOLANA_PROXY.
    // Must come before `with_tee` (it resets the TEE pin).
    if let Ok(proxy) = std::env::var("ZOLANA_PROXY") {
        client = client.with_proxy(&proxy).expect("proxy");
    }
    // Remote provers need a TEE attestation policy (Helius publishes them in
    // helius-labs/zolana prover/tee/deployments); loopback provers do not.
    match std::env::var("ZOLANA_TEE_POLICY") {
        Ok(path) => {
            let json = std::fs::read_to_string(path).expect("read policy");
            client.with_tee(spr_prover_tee::TeePolicy::from_file_json(&json).expect("policy"))
        }
        Err(_) => {
            // Default: the signed policy Helius publishes for the network
            // (what the web app uses). ZOLANA_TEE_NETWORK=mainnet to switch.
            let net = match std::env::var("ZOLANA_TEE_NETWORK").as_deref() {
                Ok("mainnet") => spr_client::prover::tee::TeeNetwork::Mainnet,
                _ => spr_client::prover::tee::TeeNetwork::Devnet,
            };
            client.with_signed_tee(spr_client::prover::tee::SignedTeePolicy::for_network(net))
        }
    }
}

#[test]
#[ignore = "needs a reachable prover + proving keys (ZOLANA_PROVER_URL)"]
fn live_sol_private_transfer_shows_both_sides() {
    let w = world_sol();
    let r = w
        .fork
        .simulate_private(
            &w.alice,
            Asset::Sol,
            SOL / 2,
            Target::Shielded { recipient: &w.bob, view_as_recipient: true },
            live_prover(),
        )
        .expect("simulate");
    assert!(r.sim.success, "{:?} {:?}", r.sim.error, r.sim.logs);
    println!("CU {} sender {:?} -> {:?}; bob {:?} -> {:?}",
        r.sim.compute_units, r.sender_before, r.sender_after, r.recipient_before, r.recipient_after);
    assert_eq!(r.sender_before.amount, 2 * SOL);
    assert_eq!(r.sender_after.unwrap().amount, 2 * SOL - SOL / 2);
    assert_eq!(r.recipient_before.unwrap().amount, 0);
    assert_eq!(r.recipient_after.unwrap().unwrap().amount, SOL / 2);
}

#[test]
#[ignore = "needs a reachable prover + proving keys (ZOLANA_PROVER_URL)"]
fn live_spl_private_transfer_shows_both_sides() {
    let mut fork = SppFork::new(&elf()).expect("fork");
    let alice = Keypair::new();
    let alice_sh = ShieldedKeypair::from_keypair(&alice).unwrap();
    let bob = ShieldedKeypair::from_keypair(&Keypair::new()).unwrap();
    fork.fund(&alice.pubkey(), 10 * SOL).unwrap();
    let mint = fork.create_spl_asset().unwrap();
    let tok = fork.fund_tokens(&mint, &alice.pubkey(), 1_000).unwrap();
    fork.commit_shield_spl(&alice, &mint, &tok, 800, &alice_sh).unwrap();
    let r = fork
        .simulate_private(
            &alice,
            Asset::Spl(mint),
            300,
            Target::Shielded { recipient: &bob, view_as_recipient: true },
            live_prover(),
        )
        .expect("simulate");
    assert!(r.sim.success, "{:?} {:?}", r.sim.error, r.sim.logs);
    println!("CU {} alice {:?} -> {:?}; bob {:?} -> {:?}",
        r.sim.compute_units, r.sender_before, r.sender_after, r.recipient_before, r.recipient_after);
    assert_eq!(r.sender_after.unwrap().amount, 500);
    assert_eq!(r.recipient_after.unwrap().unwrap().amount, 300);
}

#[test]
#[ignore = "needs a reachable prover + proving keys (ZOLANA_PROVER_URL)"]
fn live_sol_unshield() {
    let w = world_sol();
    let dest = Keypair::new().pubkey();
    let r = w
        .fork
        .simulate_private(&w.alice, Asset::Sol, SOL, Target::Public(dest), live_prover())
        .expect("simulate");
    assert!(r.sim.success, "{:?} {:?}", r.sim.error, r.sim.logs);
    println!("public {:?} -> {:?}; shielded {:?} -> {:?}", r.public_before, r.public_after, r.sender_before, r.sender_after);
    assert_eq!(r.public_after.unwrap() - r.public_before.unwrap(), SOL);
    assert_eq!(r.sender_after.unwrap().amount, SOL);
}
