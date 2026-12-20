// "Start here" checklist for a first-time visitor. Pure rendering: every tick comes from real state
// (simulator reachable, key connected, balances read from devnet, simulations actually run).
export interface GuideState {
  serverUp: boolean; connected: boolean; address: string | null;
  pubSol: number | null; shSol: number | null;
  recipientSet: boolean; simulatedTransfer: boolean; sawTrace: boolean; ranDemo: boolean;
}
const esc = (s: unknown) => String(s ?? "").replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]!));

export function renderGuide(g: GuideState): string {
  const steps: { done: boolean; title: string; how: string }[] = [
    { done: g.serverUp, title: "The local simulator is running",
      how: `This page talks to a small program on your machine (127.0.0.1:8787) that runs the transaction in a local copy of the chain. It is not reachable yet. In your terminal, run <code>./run-browser-test.sh</code> in <code>work/private-tx-sim</code> and leave it open.` },
    { done: g.connected, title: "Get a devnet key",
      how: `Easiest: click <b>Use a throwaway devnet key (no wallet)</b> below. It is created in this browser, devnet only, no wallet pop-ups. (You can use Phantom/Solflare instead; it will ask you to sign a short text message, not a transaction.)` },
    { done: (g.pubSol ?? 0) >= 0.06, title: "Put some free devnet SOL on it",
      how: `Open <a href="https://faucet.solana.com" target="_blank" rel="noopener">faucet.solana.com</a>, choose <b>devnet</b>, paste your address${g.address ? ` <code>${esc(g.address)}</code>` : ""} and request 1 SOL. Then press <b>Refresh balances</b>. <button id="g-copy">Copy my address</button> ${g.pubSol != null ? `<span class="mut">(public balance now: ${g.pubSol.toFixed(4)} SOL)</span>` : ""}` },
    { done: (g.shSol ?? 0) > 0, title: "Shield 0.05 SOL (make a private balance)",
      how: `In card <b>2. Shield SOL</b> click <b>Simulate</b>, read the result, then <b>Sign and send</b>. This is the only step that sends a transaction (devnet, free). Wait for "Landed", then press <b>Refresh balances</b>: "shielded" should show 0.05.` },
    { done: g.recipientSet, title: "Choose who to pay",
      how: `<button id="g-recip" class="p">Generate a demo recipient</button> fills card 3 with a brand-new private address nobody owns. Or paste any registered Solana address.` },
    { done: g.simulatedTransfer, title: "Simulate a private transfer of 0.01 SOL",
      how: `In card <b>3. Private transfer</b> click <b>Simulate</b> (a few seconds: it asks the Helius prover for a real proof). Nothing is sent. Under "Local fork simulation" read: notes spent, notes received (your change), outputs not yours, and the net change of your shielded balance.` },
    { done: g.sawTrace, title: "Open the full trace and check nothing comes from the form",
      how: `Click <b>Show full trace</b>. Step 1 lists exactly what the simulator received (<code>form values received: none</code>). Step 7 shows each output decrypted with your key and its commitment recomputed vs on-chain. For the raw request: DevTools &gt; Network &gt; <code>simulate</code>.` },
    { done: g.ranDemo, title: "Watch a malicious app get caught",
      how: `In card <b>5</b> click <b>Simulate honest vs malicious</b>. Step 1 builds the correct transfer; step 2 builds a transaction that says the same sentence but also sends the rest of your note to an unknown address. The simulation shows your balance dropping more than declared, with a MISMATCH flag. Never sent.` },
  ];
  const next = steps.findIndex((s) => !s.done);
  const doneCount = steps.filter((s) => s.done).length;
  const rows = steps.map((s, i) => {
    const state = s.done ? "done" : i === next ? "next" : "todo";
    const mark = s.done ? "✓" : i === next ? "→" : String(i + 1);
    return `<div class="gstep ${state}"><span class="gmark">${mark}</span><div><div class="gtitle">${esc(s.title)}</div>${i === next ? `<div class="ghow">${s.how}</div>` : ""}</div></div>`;
  }).join("");
  return `<div class="card guide"><b>Start here</b> <span class="mut">(${doneCount} of ${steps.length} done; about 10 minutes)</span>
    <div class="mut" style="margin:4px 0 8px">Why: a private transaction is opaque to a wallet, so a user signs blind. This page shows what a pre-sign simulation reveals: what you spend, what you receive, what is not yours, step by step. Devnet, test SOL only.</div>
    ${rows}
    ${next === -1 ? `<div class="ok" style="margin-top:8px">All done. That is the whole idea: simulate before you sign. Limits: sender-side view only (other people's amounts stay hidden), local fork, devnet.</div>` : ""}</div>`;
}
