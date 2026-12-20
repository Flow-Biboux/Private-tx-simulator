//! The simulation keys accept forged proofs, natively (groth16-solana).
use groth16_solana::groth16::{Groth16Verifier, Groth16Verifyingkey};
use private_tx_sim::simvk;
use spr_interface::verifying_keys::transfer_confidential_1_2::VERIFYINGKEY;

#[test]
fn forged_proof_verifies_against_vendored_sim_key() {
    let vk: &Groth16Verifyingkey = &VERIFYINGKEY;
    let sim = simvk::vk("transfer_confidential_1_2");
    assert_eq!(vk.vk_alpha_g1, sim.alpha_g1);
    assert_eq!(vk.vk_delta_g2, sim.delta_g2);
    let mut public = [0u8; 32];
    public[31] = 7;
    public[5] = 1;
    let p = simvk::forge("transfer_confidential_1_2", &public);
    let inputs = [public];
    let mut v = Groth16Verifier::new(&p.a, &p.b, &p.c, &inputs, vk).expect("verifier");
    v.verify().expect("forged proof verifies");
    // a different public input must not verify
    let mut other = public;
    other[31] = 8;
    let inputs2 = [other];
    let mut v = Groth16Verifier::new(&p.a, &p.b, &p.c, &inputs2, vk).expect("verifier");
    assert!(v.verify().is_err());
}
