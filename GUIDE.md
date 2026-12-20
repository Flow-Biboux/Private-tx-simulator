# Private Tx Simulator: guided first visit (10 minutes, devnet)

**What this is.** A pre-sign simulation for Helius private (shielded) Solana transactions. A wallet normally sees an opaque proof and ciphertexts, so the user signs on trust in the dapp. This tool runs the exact transaction bytes in a local copy of the chain and, using only the user's own key, shows what would happen: notes spent, notes received, outputs that are not yours, and the net change of the shielded balance. Every step is exposed in a trace so you can check that nothing comes from a form.

**What it is not.** No claim that anything in the pool is broken. It uses your real prover, the unpatched devnet pool program and live devnet state. It is a sender-side view (other people's amounts stay hidden), devnet only, test keys only.

If you only want to read first: a recorded-results page and a short video accompany the repo link you received.

## What you need
Rust (https://rustup.rs), Node 18+, git, and a Helius API key (a free one is fine). About 5 minutes of compile the first time.

## Run it (one command)
```
git clone <REPO_URL>
cd <REPO_DIR>
./run-browser-test.sh
```
The script checks your tools, asks once for your Helius key (saved only in `web/.env`, git-ignored), builds a small local simulator, starts it on `127.0.0.1:8787` (local only) and starts the web app. Open the address it prints (usually http://localhost:5173).

## In the page: follow the "Start here" box
It ticks each step by itself from real state, and always shows the next action:
1. Simulator running (green tick appears by itself).
2. Click **Use a throwaway devnet key**. Created in your browser, no wallet pop-ups.
3. Fund its address with 1 devnet SOL at https://faucet.solana.com (choose devnet). Press **Refresh balances**.
4. Card 2: **Simulate**, then **Sign and send** a 0.05 SOL shield (the only transaction sent, free devnet).
5. **Generate a demo recipient** (fills card 3 with a new private address).
6. Card 3: **Simulate** a 0.01 SOL private transfer. Nothing is sent. Read the "Local fork simulation" card.
7. **Show full trace**: step 1 lists what the simulator received (`form values received: none`); step 7 shows each output decrypted with your key and its commitment recomputed vs on-chain.
8. Card 5: **Simulate honest vs malicious**. First the correct transfer, then a transaction that says the same sentence but also sends the rest of your note to an unknown address. The simulation shows the balance dropping more than declared and a MISMATCH flag. It can never be sent from the page.

## How to check the claims yourself
- Browser DevTools, Network tab, request `simulate` to 127.0.0.1:8787: the exact body (transaction bytes, payer, seed, your wallet's own notes). No amount or recipient from the form.
- Same trace without the web page: `HELIUS_API_KEY=... cargo run --bin ptxsim_fork -- --tx tx.b64 --seed-file seed.txt` (see README, "How to verify yourself").
- Tests: `cargo test` (33 offline tests, including: the trace for a transaction built by a separate dapp module equals the CLI trace on the same bytes).

## Honest limits
Local fork on devnet with test keys. Sender-side only. Token-2022 extension tokens against the deployed pool are not re-tested yet (waiting for the zolana #633 deploy). The malicious case is a demo built by a separate module in this repo, not a real dapp.

## If something goes wrong
- "Helius devnet answered HTTP 401": the key is wrong; edit `web/.env` (`HELIUS_API_KEY=your_key`) and rerun.
- Page says it cannot reach the simulator: the script must stay open in its terminal.
- Port 5173 busy: the app starts on 5174; both work.
- Anything else: send the red message (or the trace's "Copy raw response") to the author.

## Feedback welcome
What would make this useful for the SDK or for wallets (a received-amount check, a preview helper, a PR)? The author is happy to build it.
