//! Simulation-only Groth16 verifying keys ("proof-skipping" mode).
//!
//! The pool program verifies one Groth16 proof per private transaction. The
//! real proving keys (hundreds of MB) and a prover are needed to make one, and
//! a wallet that only wants to *preview* a transfer should not have to wait for
//! one. For a simulation the proof does not need to be sound, only to pass the
//! pool's check so the rest of the program (nullifier checks, tree roots,
//! token movements, encrypted outputs) runs for real.
//!
//! This module derives a verifying key for each circuit from a **public**
//! seed. Anyone, including this crate, can then forge a proof for any public
//! input. The key is patched into the pool binary (`gen_simvk`) and into a
//! vendored copy of `spr-interface`, so the SDK's local proof check accepts it.
//!
//! These keys must never be used on a real cluster: a proof made with them
//! proves nothing and the real program rejects it. That is the point: a
//! simulation can never produce a spendable transaction.

use ark_bn254::{Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, Field, PrimeField};
use sha2::{Digest, Sha256};

const SEED: &[u8] = b"private-tx-sim/simulation-only-trapdoor/v1";

fn scalar(label: &str) -> Fr {
    let mut h = Sha256::new();
    h.update(SEED);
    h.update(label.as_bytes());
    Fr::from_be_bytes_mod_order(&h.finalize())
}

fn g1_bytes(p: &G1Affine) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&p.x.into_bigint().to_bytes_be());
    out[32..].copy_from_slice(&p.y.into_bigint().to_bytes_be());
    out
}

/// BN254 G2 in the on-chain verifier's encoding: x.c1 | x.c0 | y.c1 | y.c0.
fn g2_bytes(p: &G2Affine) -> [u8; 128] {
    let mut out = [0u8; 128];
    out[..32].copy_from_slice(&p.x.c1.into_bigint().to_bytes_be());
    out[32..64].copy_from_slice(&p.x.c0.into_bigint().to_bytes_be());
    out[64..96].copy_from_slice(&p.y.c1.into_bigint().to_bytes_be());
    out[96..].copy_from_slice(&p.y.c0.into_bigint().to_bytes_be());
    out
}

fn g1(s: Fr) -> G1Affine {
    (G1Projective::from(G1Affine::generator()) * s).into_affine()
}

fn g2(s: Fr) -> G2Affine {
    (G2Projective::from(G2Affine::generator()) * s).into_affine()
}

/// A verifying key as the pool program and `groth16-solana` store it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimVk {
    pub alpha_g1: [u8; 64],
    pub beta_g2: [u8; 128],
    pub gamma_g2: [u8; 128],
    pub delta_g2: [u8; 128],
    pub ic: [[u8; 64]; 2],
}

struct Trapdoor {
    alpha: Fr,
    beta: Fr,
    gamma: Fr,
    delta: Fr,
    ic0: Fr,
    ic1: Fr,
}

/// `circuit` is the proving-key name, e.g. `transfer_confidential_1_2`.
fn trapdoor(circuit: &str) -> Trapdoor {
    Trapdoor {
        alpha: scalar("alpha"),
        beta: scalar("beta"),
        gamma: scalar("gamma"),
        delta: scalar(&format!("delta/{circuit}")),
        ic0: scalar(&format!("ic0/{circuit}")),
        ic1: scalar(&format!("ic1/{circuit}")),
    }
}

/// The simulation verifying key of `circuit`.
pub fn vk(circuit: &str) -> SimVk {
    let t = trapdoor(circuit);
    SimVk {
        alpha_g1: g1_bytes(&g1(t.alpha)),
        beta_g2: g2_bytes(&g2(t.beta)),
        gamma_g2: g2_bytes(&g2(t.gamma)),
        delta_g2: g2_bytes(&g2(t.delta)),
        ic: [g1_bytes(&g1(t.ic0)), g1_bytes(&g1(t.ic1))],
    }
}

/// A proof in the form the SDK's `Proof` carries: `a` already negated.
pub struct ForgedProof {
    pub a: [u8; 64],
    pub b: [u8; 128],
    pub c: [u8; 64],
}

/// Forge a proof that `circuit`'s simulation key accepts for `public_input`
/// (32 bytes, big-endian). It proves nothing; see the module docs.
pub fn forge(circuit: &str, public_input: &[u8; 32]) -> ForgedProof {
    let t = trapdoor(circuit);
    let x = Fr::from_be_bytes_mod_order(public_input);
    let tag = format!("{circuit}/{}", Sha256::digest(public_input).iter().map(|b| format!("{b:02x}")).collect::<String>());
    let a = scalar(&format!("forge-a/{tag}"));
    let b = scalar(&format!("forge-b/{tag}"));
    // a*b = alpha*beta + gamma*(ic0 + x*ic1) + delta*c
    let c = (a * b - t.alpha * t.beta - t.gamma * (t.ic0 + x * t.ic1))
        * t.delta.inverse().expect("delta is non-zero");
    let a_neg = -g1(a);
    ForgedProof {
        a: g1_bytes(&a_neg),
        b: g2_bytes(&g2(b)),
        c: g1_bytes(&g1(c)),
    }
}
