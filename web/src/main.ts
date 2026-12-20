import {
  getBase64EncodedWireTransaction, getSignatureFromTransaction, getTransactionDecoder,
  getTransactionEncoder, address, type Transaction, createKeyPairSignerFromPrivateKeyBytes,
  signTransaction as kitSign, type KeyPairSigner,
} from "@solana/kit";
import {
  LocalKeys, ShieldedKeypair, SigningKey, SOL_MINT, Wallet, buildDepositTransaction, buildTransferTransaction, buildWithdrawalTransaction,
  createSprClient, getPrivateTokenBalances, initializePoseidon, syncWallet,
} from "@heliuslabs/spr";
import { buildRegistrationTransaction, resolveRegisteredAddress } from "@heliuslabs/spr/wallet";
import { SignedTeePolicy } from "@heliuslabs/spr/client";
import { ShieldedAddress } from "@heliuslabs/spr/keypair";
import * as W from "./wallet";
import { releaseLeases, walletNotesForSim, notesTable } from "./diag";
import { renderTrace, renderEffects } from "./trace";
import { renderGuide, type GuideState } from "./guide";
import { buildMaliciousTransfer } from "./maliciousDapp";

const $ = (s: string) => document.querySelector(s) as HTMLElement;
const esc = (s: unknown) => String(s ?? "").replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]!));
const sol = (l: bigint) => (Number(l) / 1e9).toFixed(6);
const safeJson = (v: unknown) => JSON.stringify(v, (_, x) => (typeof x === "bigint" ? x.toString() : x));
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (h: string) => Uint8Array.from(h.match(/../g)!.map((x) => parseInt(x, 16)));

let burner: KeyPairSigner | null = null;
let ringOwner: ShieldedKeypair | null = null;
let ringSigner: KeyPairSigner | null = null;
const RING_MESSAGE = "Private Tx Simulator (devnet)\n\nSign to unlock your private balance in this tab.\nThis is not a transaction and costs nothing.";
let client: any, conn: W.Connected | null = null, wallet: Wallet | null = null, keys: LocalKeys | null = null, myAddr: ShieldedAddress | null = null;
const log = (html: string) => { $("#out").innerHTML = html; };
const chain = (e: any, depth = 0): string => {
  if (!e || depth > 6) return "";
  const det = e.details ? " " + JSON.stringify(e.details, (_, x) => (typeof x === "bigint" ? x.toString() : x)).slice(0, 300) : "";
  return `${"  ".repeat(depth)}${e.code ?? e.name ?? "error"}: ${e.message ?? ""}${det}\n` + chain(e.cause, depth + 1);
};
const friendly = (e: unknown) => /WALLET_INSUFFICIENT_BALANCE/.test(String(e) + JSON.stringify((e as any)?.code ?? "")) && !/requested.{0,6}[1-9]\d{2,}/.test(String(e)) ? "The wallet has no spendable shielded note right now (its note list is below). Press Resync notes." : /USER_REGISTRY_RECORD_NOT_FOUND/.test(String(e)) ? "That Solana address has not registered private keys yet. Ask its owner to connect in this app and click Register my keys, or paste their shielded address (hex)." : /401/.test(String(e)) ? "RPC says 401 Unauthorized: the dev server has no valid Helius key. Stop it, put HELIUS_API_KEY=your_key in web/.env, run npm run dev again." : String(e);

// ---- "Start here" guide state (all from real state, nothing assumed)
const gs: GuideState = { serverUp: false, connected: false, address: null, pubSol: null, shSol: null, recipientSet: false, simulatedTransfer: false, sawTrace: false, ranDemo: false };
function updateGuide() {
  gs.connected = !!conn; gs.address = conn?.account.address ?? null;
  gs.recipientSet = !!(document.querySelector("#to") as HTMLInputElement | null)?.value.trim();
  const el = document.querySelector("#guide"); if (el) el.innerHTML = renderGuide(gs);
}
async function pingServer() {
  try { gs.serverUp = (await fetch("http://127.0.0.1:8787/health")).ok; } catch { gs.serverUp = false; }
  updateGuide();
}
function wireGuide() {
  const g = $("#guide");
  g.addEventListener("click", async (ev) => {
    const id = (ev.target as HTMLElement).id;
    if (id === "g-copy" && conn) { await navigator.clipboard.writeText(conn.account.address); (ev.target as HTMLElement).textContent = "Copied"; }
    if (id === "g-recip") {
      const kp = ShieldedKeypair.fromKeypair(SigningKey.fromEd25519Bytes(crypto.getRandomValues(new Uint8Array(32)) as any));
      const addr = await Promise.resolve(kp.shieldedAddress());
      const to = document.querySelector("#to") as HTMLInputElement | null;
      if (to) { to.value = hex((addr as any).toBytes()); to.scrollIntoView({ behavior: "smooth", block: "center" }); }
      updateGuide();
    }
  });
  document.addEventListener("toggle", (ev) => { const d = ev.target as HTMLDetailsElement; if (d.open && /Show full trace/.test(d.textContent?.slice(0, 40) ?? "")) { gs.sawTrace = true; updateGuide(); } }, true);
  document.addEventListener("input", () => updateGuide());
  setInterval(pingServer, 4000); pingServer();
}

async function init() {
  wireGuide();
  await initializePoseidon();
  client = await createSprClient({
    solanaRpcUrl: `${location.origin}/rpc`,
    indexerUrl: `${location.origin}/rpc/v1/spr`,
    proverUrl: `${location.origin}/rpc/v1/spr`,
    allowInsecureHttp: true,
    proverTee: SignedTeePolicy.forNetwork("devnet"),
  } as any);
  W.discover();
  setTimeout(draw, 400);
}

function draw() {
  const ws = W.wallets();
  if (!conn) {
    $("#app").innerHTML = `<div class="card"><b>1. Connect a wallet</b> <span class="mut">(Wallet Standard; set it to devnet)</span><div class="row">${
      ws.length ? ws.map((w, i) => `<button class="p" data-w="${i}">${esc(w.name)}</button>`).join("") : '<span class="mut">No wallet found. Install Phantom/Solflare/Backpack, reload.</span>'
    }<button id="burner">Use a throwaway devnet key (no wallet)</button></div>
    <div class="mut">If your wallet blocks this page ("scam site" on localhost), use the throwaway key: it is generated in this browser and kept in localStorage. Devnet only, never put real funds on it.</div></div><div id="out"></div>`;
    $("#burner").onclick = doBurner; updateGuide();
    document.querySelectorAll("button[data-w]").forEach((b) => ((b as HTMLElement).onclick = () => doConnect(ws[+(b as HTMLElement).dataset.w!])));
    return;
  }
  $("#app").innerHTML = `
  <div class="card"><b>Wallet</b> <code id="who"></code><div id="bal" class="mut">loading balances…</div>
    <div class="mut">Your shielded address (share it so others can pay you privately): <code id="saddr"></code></div>
    <div class="row"><button id="refresh">Refresh balances</button><button id="reg">Register my keys (so people can pay my Solana address)</button><button id="resync">Resync notes</button></div><div id="notes"></div></div>
  <div class="card"><b>2. Shield SOL</b> <span class="mut">(public to your private balance)</span>
    <div class="row"><div><label>amount (SOL)</label><input id="dep" value="0.05" size="8"></div>
    <button class="p" data-act="dep-sim">Simulate</button><button data-act="dep-send" disabled id="dep-send">Sign and send</button></div></div>
  <div class="card"><b>3. Private transfer</b> <span class="mut">(shielded to another wallet)</span>
    <div class="row"><div style="flex:1"><label>recipient: Solana address (registered) or shielded address (hex)</label><input id="to" style="width:100%"></div>
    <div><label>amount (SOL)</label><input id="amt" value="0.01" size="8"></div></div>
    <div class="row"><button class="p" data-act="tr-sim">Simulate</button><button data-act="tr-send" disabled id="tr-send">Sign and send</button></div></div>
  <div class="card"><b>4. Unshield</b> <span class="mut">(shielded back to a public wallet)</span>
    <div class="row"><div style="flex:1"><label>send to Solana address (default: your own wallet)</label><input id="wto" style="width:100%"></div>
    <div><label>amount (SOL)</label><input id="wamt" value="0.01" size="8"></div></div>
    <div class="row"><button class="p" data-act="wd-sim">Simulate</button><button data-act="wd-send" disabled id="wd-send">Sign and send</button></div></div>
  <div class="card"><b>5. Malicious dapp demo</b> <span class="mut">(devnet, simulation only: this transaction can never be sent from here)</span>
    <div class="mut">Two separate simulations, side by side, for the recipient and amount typed in card 3. Left: an honest dapp's transaction. Right: a separate "attacker dapp" module's transaction, which is ONE single transaction that sends what you typed AND, hidden, the rest to an unknown address. With one shielded note it is one transfer with two outputs (e.g. 0.01 + 0.03 from a 0.04 note); with 2+ notes it is two transfer instructions. Both go through the same simulator, same trace. The simulator only gets the bytes.</div>
    <div class="row"><button class="p" id="demo">Simulate honest vs malicious</button></div></div>
  <div id="out"></div>`;
  $("#who").textContent = conn.account.address;
  $("#saddr").textContent = hex(myAddr!.toBytes());
  $("#refresh").onclick = refresh; $("#reg").onclick = register; $("#resync").onclick = resync; $("#demo").onclick = compareDemo;
  updateGuide();
  document.querySelectorAll("button[data-act]").forEach((b) => ((b as HTMLElement).onclick = () => run((b as HTMLElement).dataset.act!)));
  refresh();
}

async function doConnect(w: W.WsWallet) {
  try {
    conn = await W.connect(w);
    log("Your wallet will ask you to sign a short text message to unlock your private balance. It is not a transaction and costs nothing.");
    const sig = await W.signMessage(conn, new TextEncoder().encode(RING_MESSAGE));
    // Same idea as pescrow: seed = SHA-256(wallet signature). Ed25519 signatures are deterministic,
    // so the same wallet always gets the same private balance. The seed stays in this tab.
    const seed = new Uint8Array(await crypto.subtle.digest("SHA-256", sig as BufferSource));
    ringSeedHex = Array.from(seed, (b) => b.toString(16).padStart(2, "0")).join("");
    ringOwner = ShieldedKeypair.fromKeypair(SigningKey.fromEd25519Bytes(seed as any));
    ringSigner = await createKeyPairSignerFromPrivateKeyBytes(seed);
    keys = LocalKeys.fromKeypair(ringOwner, client.proofService);
    myAddr = keys.address();
    wallet = new Wallet({ identity: myAddr });
    draw();
  } catch (e) { conn = null; draw(); log(`<span class="bad">${esc(e)}</span>`); }
}

async function doBurner() {
  try {
    let hexSeed = ""; try { hexSeed = localStorage.getItem("ptxsim-devnet-seed") ?? ""; } catch {}
    if (!/^[0-9a-f]{64}$/.test(hexSeed)) {
      hexSeed = hex(crypto.getRandomValues(new Uint8Array(32)));
      try { localStorage.setItem("ptxsim-devnet-seed", hexSeed); } catch {}
    }
    const seed = unhex(hexSeed);
    burner = await createKeyPairSignerFromPrivateKeyBytes(seed);
    const kp = ShieldedKeypair.fromKeypair(SigningKey.fromEd25519Bytes(seed as any));
    keys = LocalKeys.fromKeypair(kp, client.proofService);
    myAddr = keys.address();
    wallet = new Wallet({ identity: myAddr });
    conn = { wallet: null as any, account: { address: burner.address }, publicKey: new Uint8Array() };
    draw();
    log(`Throwaway key ready. Fund <code>${burner.address}</code> with devnet SOL at faucet.solana.com, then Refresh.`);
  } catch (e) { conn = null; burner = null; draw(); log(`<span class="bad">${esc(e)}</span>`); }
}

async function refresh() {
  try {
    const owner = address(conn!.account.address);
    const pub = (await client.solanaRpc.getBalance(owner).send()).value as bigint;
    await syncWallet({ client, wallet: wallet!, keys: keys! });
    const b = wallet!.balance(SOL_MINT);
    gs.pubSol = Number(pub) / 1e9; gs.shSol = Number(b.amount) / 1e9; updateGuide();
    $("#bal").innerHTML = `public <span class="n">${sol(pub)}</span> SOL &nbsp; shielded <span class="n">${sol(b.amount)}</span> SOL <span class="mut">(decrypted here, only this wallet's notes fetched from the indexer)</span>`;
  } catch (e) { $("#bal").innerHTML = `<span class="bad">${esc(friendly(e))}</span>`; }
}

let rows_extra = "";
let ringSeedHex = "";

// Local fork simulation (cargo run --bin ptxsim_serve). The request holds ONLY: payer, tx bytes, your decrypt seed,
// and your wallet's own unspent notes. No form value (amount, recipient) is sent: DevTools > Network shows it.
let lastRaw: { req: any; res: any } | null = null;
const redact = (req: any) => ({ ...req, decrypt_seeds: Object.fromEntries(Object.keys(req.decrypt_seeds ?? {}).map((k) => [k, "<64 hex seed: redacted in this copy>"])) });
async function forkCall(tx: Transaction, payer: string): Promise<{ req: any; res: any } | { error: string }> {
  const req = { payer, tx: getBase64EncodedWireTransaction(tx), decrypt_seeds: ringSeedHex ? { you: ringSeedHex } : {}, wallet_notes: walletNotesForSim(wallet!) };
  try {
    const r = await fetch("http://127.0.0.1:8787/simulate?cluster=devnet", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(req) });
    const res = await r.json();
    if (res.error && res.ok === undefined) return { error: String(res.error) };
    return { req, res };
  } catch { return { error: `could not reach the local simulator at 127.0.0.1:8787 (not started, or the browser blocked it). Start it with: cargo run --bin ptxsim_serve. This page is at ${location.origin}.` }; }
}
function forkBody(res: any): string {
  return `<div>${res.ok ? '<span class="ok">OK</span>' : '<span class="bad">FAILED</span>'} <span class="mut">${res.cu} CU, live pool program, accounts imported from devnet</span>
    ${res.error ? `<div class="bad">${esc(String(res.error))}</div>` : ""}</div>
    ${renderEffects((res.effects ?? [])[0])}
    <details><summary><b>Show full trace</b> <span class="mut">(every step, nothing derived from the form)</span></summary>${renderTrace(res.trace)}</details>`;
}
async function localFork(tx: Transaction, payer: string) {
  const out = await forkCall(tx, payer);
  if ("error" in out) return $("#out").insertAdjacentHTML("beforeend", `<div class="card"><b>Local fork simulation</b> <span class="bad">${esc(out.error)}</span></div>`);
  lastRaw = out;
  $("#out").insertAdjacentHTML("beforeend", `<div class="card"><b>Local fork simulation</b> ${forkBody(out.res)}
    <div class="row"><button id="cpreq">Copy raw request</button><button id="cpres">Copy raw response</button></div>
    <div class="mut">The request copy hides your decrypt seed. It contains the tx bytes, your payer address and your wallet's unspent notes, nothing typed in the form.</div></div>`);
  $("#cpreq").onclick = () => navigator.clipboard.writeText(JSON.stringify(redact(lastRaw!.req), null, 2));
  $("#cpres").onclick = () => navigator.clipboard.writeText(JSON.stringify(lastRaw!.res, null, 2));
}
let lastSlot: bigint | null = null;
async function resync() {
  try {
    releaseLeases(wallet!);
    await syncWallet({ client, wallet: wallet!, keys: keys!, ...(lastSlot ? { config: { requireSlot: lastSlot } } : {}) } as any);
    $("#notes").innerHTML = notesTable(wallet!, wallet!.lastSynced, esc);
    await refresh();
  } catch (e) { $("#notes").innerHTML = `<span class="bad">${esc(friendly((e as any)?.message ?? e))}</span>`; }
}

// Side by side: honest tx vs the attacker dapp's tx, same trace format. Neutral facts + a declared-vs-simulated flag.
async function compareDemo() {
  try {
    const payer = conn!.account.address;
    const to = (document.querySelector("#to") as HTMLInputElement).value.trim();
    if (!to) throw new Error("enter a recipient in card 3 first");
    const declared = BigInt(Math.round(parseFloat((document.querySelector("#amt") as HTMLInputElement).value) * 1e9));
    const recipient: any = /^[0-9a-f]{128,}$/i.test(to) ? ShieldedAddress.fromBytes(unhex(to)) : address(to);
    const said = `send ${sol(declared)} SOL to ${to}`;
    const note = (html: string) => `<div class="card"><div class="mut">${html}</div></div>`;
    // two columns, filled one after the other: honest first, then the malicious one
    log(`<div class="row" style="align-items:flex-start"><div id="demoL" style="flex:1;min-width:320px"></div><div id="demoR" style="flex:1;min-width:320px"></div></div>
      <div class="mut">Nothing is signed or sent. The attacker address is generated by the demo dapp and never shown to the simulator.</div>`);
    const L = $("#demoL"), R = $("#demoR");
    const col = async (title: string, tx: Transaction) => {
      const o = await forkCall(tx, payer);
      if ("error" in o) return `<div class="card"><b>${title}</b> <span class="bad">${esc(o.error)}</span></div>`;
      const net = (o.res.effects?.[0]?.net ?? []).find((n: any) => n.mint === "11111111111111111111111111111111");
      const falls = net ? BigInt(String(net.delta).replace("-", "")) : null;
      const mismatch = falls != null && falls !== declared;
      return `<div class="card"><b>${title}</b>
        <div class="mut">The dapp says: ${esc(said)}</div>
        <div class="mut"><b>Decoded from the bytes:</b> ONE transaction, ${esc(o.res.trace?.decode?.instructions?.length ?? "?")} instruction(s) (${esc((o.res.trace?.decode?.instructions ?? []).map((q: any) => q.data_len + " bytes of data").join(" + "))}), ${esc(o.res.trace?.events?.outputs?.length ?? "?")} private output(s), ${esc(o.res.trace?.decode?.signatures ?? "?")} signature slot(s) (your wallet as fee payer + your derived key co-signing).</div>
        ${mismatch ? `<div class="bad"><b>MISMATCH</b>: declared ${sol(declared)} SOL, simulated shielded balance change ${Number(net.delta) < 0 ? "−" : "+"}${sol(falls!)} SOL</div>` : `<div class="ok">declared ${sol(declared)} SOL = simulated change</div>`}
        ${forkBody(o.res)}</div>`;
    };
    // step 1: the correct transfer
    R.innerHTML = note("Waiting for step 1 to finish…");
    L.innerHTML = note("Step 1 of 2: syncing your notes, then building the correct transfer (one proof, a few seconds)…");
    releaseLeases(wallet!);
    await syncWallet({ client, wallet: wallet!, keys: keys!, ...(lastSlot ? { config: { requireSlot: lastSlot } } : {}) } as any);
    const honest = await buildTransferTransaction({ client, wallet: wallet!, keys: keys!, feePayer: address(payer), recipient, amount: declared });
    releaseLeases(wallet!);
    L.innerHTML = note("Step 1 of 2: simulating the correct transfer in the local fork…");
    L.innerHTML = await col("Honest dapp: the correct transfer", honest);
    // step 2: now the malicious one
    R.innerHTML = note("Step 2 of 2: now building a MALICIOUS transaction that would drain your wallet (the dapp still says the same sentence). Building the proof…");
    const evil = await buildMaliciousTransfer({ client, wallet: wallet!, keys: keys!, feePayer: payer, recipient, recipientLabel: to, declaredLamports: declared });
    releaseLeases(wallet!);
    R.innerHTML = note("Step 2 of 2: simulating the malicious transaction in the local fork…");
    R.innerHTML = await col("Malicious dapp: would drain your wallet", evil.tx);
    gs.ranDemo = true; updateGuide();
  } catch (e) { $("#out").insertAdjacentHTML("beforeend", `<span class="bad">${esc(friendly((e as any)?.message ?? e))}</span><pre>${esc(chain(e))}</pre>`); }
}
let pending: { kind: string; tx: Transaction; forced?: boolean } | null = null;

async function simulate(tx: Transaction, payer: string) {
  const wire = getBase64EncodedWireTransaction(tx);
  const r = await client.solanaRpc.simulateTransaction(wire, {
    encoding: "base64", sigVerify: false, replaceRecentBlockhash: true, commitment: "confirmed",
    accounts: { encoding: "base64", addresses: [payer] },
  }).send();
  return r.value as any;
}

function overBalance(kind: string, pub: bigint, sh: bigint, amount: bigint) {
  pending = null;
  log(`<div class="card"><b>Simulation: ${esc(kind)}</b> <span class="bad">FAILED</span> <span class="mut">caught by the local check, nothing sent</span>
    <div class="bad">Spend of ${sol(amount)} SOL exceeds your shielded balance of ${sol(sh)} SOL (short by ${sol(amount - sh)}).</div>
    <table><tr><th></th><th>before</th><th>after</th></tr>
    <tr><td>your public SOL</td><td>${sol(pub)}</td><td>unchanged (failed)</td></tr>
    <tr><td>your shielded SOL</td><td>${sol(sh)}</td><td>unchanged (failed)</td></tr></table>
    <div class="mut">The pool would reject this too: your notes cannot cover it, so no valid ZK proof exists and there is no transaction to send, even with "Send anyway". Shield more, or lower the amount.</div></div>`);
}

async function run(act: string) {
  if (act.endsWith("-send")) { if (!pending) return log("Simulate first."); return send(); }
  pending = null; $("#dep-send").setAttribute("disabled", ""); $("#tr-send").setAttribute("disabled", ""); $("#wd-send").setAttribute("disabled", "");
  try {
    if (act === "dep-send" || act === "tr-send" || act === "wd-send") return send();
    const payer = conn!.account.address;
    const before = (await client.solanaRpc.getBalance(address(payer)).send()).value as bigint;
    releaseLeases(wallet!); // an earlier Simulate keeps its notes reserved for 2 min; a new Simulate must not be blocked by it
    await syncWallet({ client, wallet: wallet!, keys: keys!, ...(lastSlot ? { config: { requireSlot: lastSlot } } : {}) } as any);
    const shBefore = wallet!.balance(SOL_MINT).amount;
    let tx: Transaction, amount: bigint, kind: string;
    if (act === "dep-sim") {
      kind = "shield"; amount = BigInt(Math.round(parseFloat((document.querySelector("#dep") as HTMLInputElement).value) * 1e9));
      log("Building the shield transaction…");
      tx = await buildDepositTransaction({ client, feePayer: address(payer), recipient: myAddr!, amount });
    } else if (act === "wd-sim") {
      kind = "unshield"; amount = BigInt(Math.round(parseFloat((document.querySelector("#wamt") as HTMLInputElement).value) * 1e9));
      const dest = (document.querySelector("#wto") as HTMLInputElement).value.trim() || payer;
      if (shBefore < amount) return overBalance("unshield", before, shBefore, amount);
      log("Requesting a ZK proof from the Helius prover (attested enclave)…");
      tx = await buildWithdrawalTransaction({ client, wallet: wallet!, keys: keys!, feePayer: address(payer), recipient: address(dest), amount });
    } else {
      kind = "private transfer"; amount = BigInt(Math.round(parseFloat((document.querySelector("#amt") as HTMLInputElement).value) * 1e9));
      const to = (document.querySelector("#to") as HTMLInputElement).value.trim();
      if (!to) throw new Error("enter a recipient");
      const recipient: any = /^[0-9a-f]{128,}$/i.test(to) ? ShieldedAddress.fromBytes(unhex(to)) : address(to);
      if (typeof recipient === "string") {
        const r = await resolveRegisteredAddress({ rpc: client, owner: recipient as any });
        if (!r) throw new Error("that Solana address has not registered shielded keys. Ask them to open this app and click Register, or paste their shielded address.");
      }
      if (shBefore < amount) return overBalance("private transfer", before, shBefore, amount);
      log("Requesting a ZK proof from the Helius prover (attested enclave)… this can take a few seconds.");
      tx = await buildTransferTransaction({ client, wallet: wallet!, keys: keys!, feePayer: address(payer), recipient, amount });
    }
    releaseLeases(wallet!); // a simulation must not hold a lease on your notes
    log("Simulating against live devnet state…");
    const sim = await simulate(tx, payer);
    const ok = !sim.err;
    const postPub = sim.accounts?.[0]?.lamports != null ? BigInt(sim.accounts[0].lamports) : null;
    const shAfter = kind === "shield" ? shBefore + amount : shBefore - amount;
    if (kind === "unshield") rows_extra = `+${sol(amount)} SOL to the destination wallet (public)`;
    const rows = [
      ["your public SOL", sol(before), postPub != null ? sol(postPub) : "n/a (simulation failed)"],
      ["your shielded SOL", sol(shBefore), ok ? sol(shAfter) : "unchanged (failed)"],
    ];
    if (kind === "unshield") rows.push(["destination (public)", "", rows_extra]);
    if (kind === "private transfer") rows.push(["recipient shielded SOL", "not visible to you", `+${sol(amount)} (as built; only they can decrypt it)`]);
    log(`<div class="card"><b>Simulation: ${esc(kind)}</b> ${ok ? '<span class="ok">OK</span>' : '<span class="bad">FAILED</span>'}
      <span class="mut">compute units ${sim.unitsConsumed ?? "?"}</span>${sim.err ? `<div class="bad">${esc(safeJson(sim.err))}</div>` : ""}
      ${safeJson(sim.err ?? "") === '"AccountNotFound"' ? '<div class="bad">Your wallet has no devnet SOL yet. Get some at faucet.solana.com (network: devnet), then simulate again.</div>' : ""}
      <table><tr><th></th><th>before</th><th>after</th></tr>${rows.map((r) => `<tr><td>${r[0]}</td><td>${r[1]}</td><td>${r[2]}</td></tr>`).join("")}</table>
      <div class="mut">Public balances come from the simulation (real program, real devnet state). Shielded amounts follow from the transaction you built: the program accepted it, so these notes would exist after landing. Nothing has been signed or sent.</div>
      <pre>${esc((sim.logs ?? []).slice(-6).join("\n"))}</pre></div>`);
    await localFork(tx, payer);
    if (kind === "private transfer" && ok) { gs.simulatedTransfer = true; updateGuide(); }
    if (!ok) {
      pending = { kind, tx, forced: true };
      $("#out").insertAdjacentHTML("beforeend", `<div class="card"><button id="force">Send anyway (skips the check; a failing transaction can still cost the fee)</button></div>`);
      $("#force").onclick = () => send();
    }
    if (ok) { pending = { kind, tx }; $(kind === "shield" ? "#dep-send" : kind === "unshield" ? "#wd-send" : "#tr-send").removeAttribute("disabled"); }
  } catch (e) {
    const insufficient = /WALLET_INSUFFICIENT_BALANCE/.test(chain(e));
    const hint = insufficient ? `<div class="card"><b>Your wallet found no spendable note</b>
      <div>The SDK asked for a note to spend and none is available. Notes this wallet knows right now:</div>${notesTable(wallet!, wallet!.lastSynced, esc)}
      <div class="mut">Usual causes: the change note of your last transfer is not indexed yet (wait a few seconds, press Resync notes), or a note is still reserved by a recent Simulate. The simulator never spends your notes.</div>
      <div class="row"><button id="resync2">Resync notes</button></div></div>` : "";
    log(`<span class="bad">${esc(friendly((e as any)?.message ?? e))}</span>${hint}<pre>${esc(chain(e))}</pre>`);
    if (insufficient) $("#resync2").onclick = async () => { await resync(); $("#out").insertAdjacentHTML("beforeend", `<div class="card">Resynced. Notes now:${notesTable(wallet!, wallet!.lastSynced, esc)}</div>`); };
  }
}

async function send() {
  if (!pending) return;
  const { kind, tx, forced } = pending; pending = null;
  $("#dep-send").setAttribute("disabled", ""); $("#tr-send").setAttribute("disabled", ""); $("#wd-send").setAttribute("disabled", "");
  try {
    let signed: any;
    if (burner) signed = await kitSign([burner.keyPair], tx);
    else {
      if (forced) log(`Sending anyway: approve in your wallet.`);
      log(`Waiting for your wallet to approve the ${esc(kind)}…`);
      const bytes = new Uint8Array(getTransactionEncoder().encode(tx));
      signed = getTransactionDecoder().decode(await W.signTransaction(conn!, bytes));
      // the ring key (derived in this tab) co-signs when the transaction needs the shielded owner as a signer
      if (ringSigner && (signed as any).signatures && ringSigner.address in (signed as any).signatures && !(signed as any).signatures[ringSigner.address]) signed = await kitSign([ringSigner.keyPair], signed);
    }
    await client.solanaRpc.sendTransaction(getBase64EncodedWireTransaction(signed), { encoding: "base64", preflightCommitment: "confirmed", ...(forced ? { skipPreflight: true } : {}) }).send();
    const sig = getSignatureFromTransaction(signed);
    log(`Sent. Confirming <code>${sig}</code> …`);
    const slot = await client.confirmTransaction(sig);
    lastSlot = BigInt(slot as any);
    await syncWallet({ client, wallet: wallet!, keys: keys!, config: { requireSlot: slot } });
    log(`<div class="card"><span class="ok">Landed</span> in slot ${slot}. <a href="https://orbmarkets.io/tx/${sig}?cluster=devnet" target="_blank">view on explorer</a></div>`);
    refresh();
  } catch (e) { log(`<span class="bad">${esc(friendly((e as any)?.message ?? e))}</span>`); }
}

async function register() {
  try {
    const owner = address(conn!.account.address);
    log("Building the registration transaction…");
    const tx = await buildRegistrationTransaction({ client, owner, address: myAddr!, payer: owner });
    if (!tx) return log("Already registered.");
    pending = { kind: "registration", tx }; log("Registering: approve the transaction in your wallet."); await send();
  } catch (e) { log(`<span class="bad">${esc(friendly((e as any)?.message ?? e))}</span>`); }
}

init().catch((e) => ($("#app").innerHTML = `<div class="bad">${esc(e)}</div>`));
