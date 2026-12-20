//! A "prover" for simulation: it returns a proof that only the
//! simulation-only verifying keys accept (see [`crate::simvk`]).
//!
//! It reads the public input hash out of the witness body, never the secrets,
//! and forges a proof for it in microseconds. Use it with the simulation pool
//! binary (`fixtures/shielded_pool_program.sim.so`); the real program rejects
//! its proofs. For a real, sound proof use a real prover (`ProverClient`).

use spr_client::{
    prover::{ProveRequest, Prover, Proof},
    ClientError,
};

use crate::simvk;

#[derive(Clone, Copy, Debug, Default)]
pub struct SimProver;

impl Prover for SimProver {
    fn prove(&self, request: &dyn ProveRequest) -> Result<Proof, ClientError> {
        let key = request.proving_key()?.name;
        let circuit = key.strip_suffix(".key").unwrap_or(&key);
        if !circuit.starts_with("transfer_confidential_") {
            return Err(ClientError::ProverFailed(format!(
                "simulation keys cover transfer_confidential_* only, got {circuit}"
            ).into()));
        }
        // The body carries nullifier secrets: parse the one public field, keep nothing.
        let body = request.body()?;
        let v: serde_json::Value = serde_json::from_str(&body)
            .map_err(|_| ClientError::ProverFailed("sim prover: body is not json".into()))?;
        let hex = v
            .get("publicInputHash")
            .and_then(|h| h.as_str())
            .ok_or_else(|| ClientError::ProverFailed("sim prover: no publicInputHash".into()))?;
        let hex = hex.trim_start_matches("0x");
        let hex = format!("{hex:0>64}");
        let mut public = [0u8; 32];
        for (i, b) in public.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
                .map_err(|_| ClientError::ProverFailed("sim prover: bad publicInputHash".into()))?;
        }
        let f = simvk::forge(circuit, &public);
        Ok(Proof { a: f.a, b: f.b, c: f.c, commitment: None })
    }
}
