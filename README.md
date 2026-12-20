# private-tx-sim

Simulate a **private** Solana transaction on your own machine and see what it does to **your** balance, decrypted, before you sign or send anything.

## Why `simulateTransaction` can't do this
- On a private transaction, the RPC only sees ciphertext. It can tell you "the tx won't fail" and "these bytes change". It can't tell you "you send 25 and keep 75".
- To decrypt you need the user's keys (ElGamal/AES for Token-2022 confidential transfers, the viewing key for Helius Privacy). Those keys must never go to an RPC.
- Sending the transaction to a third party to simulate it already leaks it: the amounts are hidden, but the counterparties, timing and intent are not.

`private-tx-sim` copies only the accounts the tx touches into a local [LiteSVM](https://github.com/LiteSVM/litesvm) fork, runs the real program code, and decrypts the before and after state with keys that never leave the process.

## What you get
- Decrypted before/after balances (public, confidential pending, confidential available)
- Success or failure with the program error, *before* sending
- Logs, compute units, fee, and every writable account's pre/post state
- A read-only run: the fork itself is never modified

## Status
| Protocol | State |
|---|---|
| Token-2022 confidential transfers (deposit, apply-pending) | done, 5 end-to-end tests on the real Token-2022 program |
| Token-2022 confidential `Transfer` / `Withdraw` (with ZK proof ixs) | next |
| Helius Privacy shield (SOL deposit): real pool program in LiteSVM, shielded balance decrypted with the user's key, before/after | done, 2 e2e tests (`tests/spp_e2e.rs`), ~38k CU |
| Helius Privacy shield of an SPL token: public and shielded token units before/after | done, 2 e2e tests, ~40k CU |
| Helius Privacy private transfer (SOL/SPL, sender AND recipient decrypted before/after) and unshield (SOL/SPL) | done in **proof-skipping mode**: 6 e2e tests (`tests/transfer_sim.rs`), ~140k CU transfer, ~144k CU SPL unshield. No ZK proof is generated; see below. A real-prover path (`ZOLANA_PROVER_URL`) exists but is not validated yet. |
| Account loading from RPC (`getMultipleAccounts`, public state only) | done (`Rpc` source) |

## Run
```bash
cargo test                      # shield + SPL shield + Token-2022 CT; live prover tests stay ignored
cargo run --bin ptxsim          # Token-2022 confidential demo
cargo run --bin ptxsim_spp      # Helius Privacy shield demo
cargo run --bin ptxsim_private  # shield SPL -> private token transfer -> unshield
```
Demo output:
```
== 1. deposit 4.00 into confidential balance
  status: OK  |  compute units: 9839
  public                      10.00 ->       6.00
  confidential pending         0.00 ->       4.00
  confidential available       0.00 ->       0.00
== 3. deposit 500.00 (more than owned): caught before sending
  status: FAIL  |  compute units: 1675
```

Helius Privacy demo:
```
== shield 0.50 SOL
  status: OK  |  compute units: 37937
  public SOL        9.0000 ->   8.5000
  shielded SOL      1.0000 ->   1.5000   (notes 1 -> 2)
== shield 50 SOL (more than owned)
  status: FAIL  (caught before sending)
== shield 250 tokens (SPL)
  status: OK  |  compute units: 39818
  public tokens      700 ->    450
  shielded tokens    300 ->    550   (notes 1 -> 2)
```

### Private transfer / unshield
```
== 2. alice sends 300 shielded tokens to bob
  status: OK  |  compute units: 140075
  alice shielded   800 ->   500
  bob   shielded     0 ->   300   (decrypted with bob's keys)
== 3. alice sends 900 (only 800 are shielded)
  status: FAIL  (InsufficientBalance { requested: 900, available: 800 }) caught before proving or sending
== 4. alice unshields 250 tokens to a public account
  alice shielded   800 ->   550
  public tokens      0 ->   250
```

#### How the transfer is simulated (read this)
A private transfer carries a Groth16 proof. Making a real one needs the pool's proving keys (hundreds of MB) and a prover, and a wallet that only wants a **preview** should not wait for one. So this tool simulates in **proof-skipping mode**:

1. The transaction is built from your decrypted notes with the official SDK (note selection, Merkle and nullifier witnesses from the fork).
2. `SimProver` returns a proof that only a **simulation-only verifying key** accepts. That key is derived from a public seed (`src/simvk.rs`), so it accepts forged proofs. It is patched into a copy of the pool binary (`fixtures/shielded_pool_program.sim.so`, made by `gen_simvk` from the program dumped from devnet) and into a vendored copy of the SDK's key module.
3. Everything else in the real pool program runs: nullifier checks, tree roots, public-input hash, token movements, encrypted outputs. The outputs are then decrypted for the sender and the recipient.

What this means, honestly:
- The balances and compute units come from the real pool program logic. The ZK constraints (e.g. conservation of value inside the circuit) are **not** checked by the simulation; the SDK's note selection enforces them client-side.
- A simulation can never become a spendable transaction. The unpatched pool binary rejects these proofs (`real_pool_binary_rejects_simulation_proofs`).
- Not yet done: a real proof through a real prover (the 3 `live_*` tests in `tests/spp_private.rs`, `--ignored`, need `ZOLANA_PROVER_URL`), and the live pool TREE account: the live protocol config and asset counter load fine (`scripts/dump_state.py`, `tests/live_state.rs`), but the pool rejects the live tree 0 (error 7001) for harness-built shields, so the tree in the tests is still created locally.
- Only the default `transfer_confidential_*` rail is covered.

Regenerate the simulation binary and keys:
```bash
cargo run --bin gen_simvk -- --pristine-vk-dir <spr-interface-0.10.0/src/verifying_keys> \
  --so-in fixtures/shielded_pool_program.so --so-out fixtures/shielded_pool_program.sim.so \
  --vendor-vk-dir vendor/spr-interface/src/verifying_keys
```

## Library
```rust
let mut fork = Fork::new();
fork.load_for(&tx, &mut Rpc { url })?;      // public accounts only
let report = fork.simulate(tx);             // never sent
let delta = keys.delta(&report, &my_token_account)?;  // decrypted locally

// Helius Privacy
let fork = SppFork::new(&elf)?;
let r = fork.simulate_shield(&user, lamports, &my_shielded_keys)?; // r.before / r.after, decrypted
let r = fork.simulate_private(&alice, Asset::Spl(mint), 300,
    Target::Shielded { recipient: &bob, view_as_recipient: true }, SimProver)?; // sender + recipient before/after
```

Third-party: `vendor/spr-interface` is a copy of the published `spr-interface` 0.10.0 (Helius, Apache-2.0) with the `transfer_confidential_*` verifying keys replaced by simulation keys; `fixtures/shielded_pool_program*.so` is the Helius Privacy pool program dumped from devnet (the `.sim.so` copy has the same key swap).

Built by BIBOUXTECH. MIT license. Wallet or RPC integration: contact via X.

## Dashboard (try it with and without simulation)
```
cd work/private-tx-sim
cargo run --bin ptxsim_dash          # live: http://127.0.0.1:8787, local fork, your own amounts
cargo run --bin ptxsim_dash -- --snapshot out.html   # static page of a recorded 5-step run
```
Three buttons: simulate only (nothing changes), simulate then send, send WITHOUT simulating (a plain wallet's view: result and raw logs, no decrypted before/after). Same proof-skipping mode and local fork as the tests; not devnet.

## Real prover (open)
2026-11-19 update: the live tests now use `SignedTeePolicy::for_network(Devnet)` (attestation passes, no policy file needed) and the transaction-signed circuit; the prover returns a proof, but the Rust client (spr 0.10) rejects it locally with `pairing check failed`, most likely because live devnet runs an older key set (the web SDK 0.9-alpha is the one that matches). Real proofs therefore work through the web app, not yet through the Rust crate. Older note: `ZOLANA_PROVER_URL=https://devnet.helius-rpc.com/v1/spr?api-key=$HELIUS_API_KEY` reaches Helius' TEE prover, but the client needs an attestation policy matching the live enclave. The policies in helius-labs/zolana `prover/tee/deployments` (main, 2026-11-17) do not match it (`EnclaveMeasurementNotAllowed`); the current one is published on a GitHub release. Alternative: run the Go prover locally (loopback needs no policy; proving keys download from the lock file, ~10-200 MB per circuit). Live tests accept `ZOLANA_PROXY` and `ZOLANA_TEE_POLICY`.

## Browser app (devnet, real chain)
`web/` (Vite + `@heliuslabs/spr` 0.9.0-alpha): connect a wallet, shield, see the decrypted shielded balance, private transfer to a chosen wallet or shielded address, unshield, simulate before signing. See `web/README.md`. Validated on devnet for shield + shielded balance + private transfer. Lessons learned and open items: `PROGRESS.md` section "STATE FOR FUTURE RUNS".

## pescrow swap test
`../pescrow-preview/` holds a patch for PrivacyStuff/pescrow adding lock/swap previews (does each side receive the other's locked note?).


## Token-2022 extensions and the malicious-split test
- `tests/t22_ext.rs`: shield / unshield of Token-2022 mints with extensions (results and the deployed-vs-source caveat: `work/e3-campaign/C_RESULTS.md`). Example fact the simulation shows: after the fee authority raises a TransferFee to 5%, unshielding 100000 debits the shielded note by 100000 and the recipient receives 95000.
- `tests/malicious_split.rs` (`SppFork::simulate_split`): an app declares "send 10 to alice" but builds one transaction paying 10 to alice and 90 to another wallet. The sender-side simulation, with no one else's keys, shows the shielded balance falling by 100 against 10 declared. The report only states facts; whether that is wanted is a separate layer. Local fork, simulation pool binary, no real ZK proof (see "modes" above).

## Wallet model: opaque tx bytes in, decrypted effects out (2026-11-19)
`SppFork::simulate_opaque(tx_bytes, user_keys)` (src/opaque.rs) takes ONLY the raw wire bytes of a dapp-built private tx, the user's shielded keys and chain state. It never reads the dapp's declared amount, recipient or notes. Effects = what the real pool program emitted in the simulation (events), decrypted with the user's key: shielded before/after per mint, notes spent/received, "N of M outputs you cannot decrypt", public lamport deltas.
- `SppFork::dapp_build_transfer_bytes` is the dapp side (test helper): it returns `Vec<u8>` only, no shared structs cross.
- Tests (`cargo test --test opaque -- --nocapture`): honest 10-of-100 transfer: alice 100 -> 90, 1 spent/1 received, 1 of 2 outputs not decryptable; bob decrypts the same bytes with his key and sees +10. Malicious dapp (10 to bob + 90 to mallory): alice ends at 0, 2 of 2 outputs not decryptable. Neutral facts, no verdict.
- Does decrypt check each note against its on-chain commitment? Yes. `spr-transaction 0.10.0` `decrypt_spendable` (src/decrypt.rs:113) calls `verify_spendable` -> `verify_owned` (src/decrypt.rs:296), which recomputes each commitment from the decoded fields (utxo.hash, :311) and drops notes whose hash differs from the published `utxo_hash` (:317). A note that does not match the chain is never counted.
- Limit: this path runs on the local LiteSVM fork with the proof-skipping pool build. Real-proof mode currently = TS e2e (`web/scripts/e2e-real.ts`): real TEE proof, unpatched pool, devnet RPC simulate, then send, then decrypt A and B from the indexer. Decrypting the events of a REAL-proof simulation on the devnet fork is not done yet.

## Real-proof e2e on devnet (web/scripts/e2e-real.ts)
Fixed test wallet (env DEVNET_TEST_SECRET), Helius TEE prover, unpatched pool, real devnet tree. Shield 0.05 SOL OK; private transfer 0.01 to B with a real proof: RPC simulate OK (139k CU), landed, A 0.05 -> 0.04, B 0 -> 0.01 (decrypted). Same transfer with one proof byte flipped: rejected by the real program (7007 InvalidTransactProofEncoding / 7008 ProofVerificationFailed); forged mode would accept it. Spending more than the shielded balance: no valid proof can be built (builder error).

## Real-proof fork simulation (devnet, wallet model)
Nothing is sent. The dapp side (TS SDK, real Helius TEE proof) exports signed tx bytes; the simulator imports only the accounts the tx touches, runs the live, unpatched pool program in LiteSVM at the live slot, and decrypts the emitted events with the user's key.
```
cd web && HELIUS_API_KEY=.. DEVNET_TEST_SECRET=.. npx tsx scripts/export-transfer.ts /tmp/t.json   # or export-unshield.ts / export-tx.ts
cd .. && cargo run --bin ptxsim_fork -- /tmp/t.json devnet
```
Observed on devnet (11-19): transfer 143k CU, sender sees 1 of 2 outputs (0.04 change), recipient sees 1 (0.01); unshield 145k CU, public +0.01 SOL. A byte-flipped proof fails in the fork. Limit: no indexer history in the fork, so it shows the new notes a key would own, not total before/after (take the "before" from the wallet).

## Local simulation service (browser -> fork sim)
`HELIUS_API_KEY=... cargo run --bin ptxsim_serve [port]` listens on 127.0.0.1:8787 only.
`POST /simulate?cluster=devnet` with `{"payer","tx"(base64),"decrypt_seeds":{"name":"<64 hex seed>"}}` returns
`{ok, cu, error, logs, changed, events:[{user, outputs_total, decryptable, not_decryptable, received[]}]}`.
Tested 2026-11-20 on a real-proof transfer (not sent): ok, 140k CU, sender decrypts 0.04 change, recipient 0.01.
Seeds stay on localhost; CORS allows only http://localhost:5173. Shown "received" = new notes for that key, not a total balance.


## How to verify yourself (transparent trace)
The simulator never takes a result from the form. What it receives is listed in `trace.input` (step 1 of the trace):
the transaction bytes (sha256 shown), your decrypt seed (name only, value never echoed), your wallet's own unspent notes,
and `form values received: none`. If a form value ever reached it, that field would be listed there.

1. Run the whole test with one command: `./run-browser-test.sh` (starts `ptxsim_serve` on 127.0.0.1:8787 and the web app).
2. In the browser: DevTools > Network > `simulate` request to 127.0.0.1:8787 > Payload: this is the exact request body
   (`tx`, `payer`, `decrypt_seeds`, `wallet_notes`). The card has "Copy raw request" (seed hidden) and "Copy raw response".
3. Click "Show full trace" under the Local fork card: 1 input, 2 decoded instructions, 3 accounts imported (source, slot, owner,
   lamports, sha256), 4 VM (LiteSVM version, pool ELF sha256, clock), 5 execution (full logs), 6 events (ciphertexts, commitments),
   7 per-output decrypt + commitment recomputed vs on-chain, 8 balance diff of every writable account.
4. Same trace without any web form, on any transaction bytes:
   `HELIUS_API_KEY=... cargo run --bin ptxsim_fork -- --tx tx.b64 --seed-file seed.txt` (`--json` for the raw object;
   `--wallet-notes notes.json` to also get the spent/net lines).
5. Test: `cargo test --test trace` asserts the trace of a tx built by a separate dapp module equals the CLI-path trace on the same
   bytes, that a form value would be flagged, and that seeds never appear in a response.
6. Malicious demo (card 5): a separate module (`web/src/maliciousDapp.ts`) builds ONE transaction that sends what you typed to the
   recipient AND, hidden, the rest to a generated attacker address. With one shielded note: one transfer instruction with two outputs
   (0.01 + 0.03 from a 0.04 note). With 2+ notes: two transfer instructions in the same transaction (two proofs; may exceed the
   transaction size limit, then the card shows the error). Honest and malicious txs are simulated side by side with the same trace;
   no send button for them. Verdict text is limited to neutral facts plus a declared-vs-simulated MISMATCH flag.

Known limit: the browser run is untested against real devnet in this build (no Helius key in the builder run); the Rust trace, CLI
path and malicious scenario are tested offline on LiteSVM with the forged-proof fixture.

First visit / sharing with someone new: see GUIDE.md (10-minute guided path; the page also has a Start here checklist).
