// Wallet-state helpers: show what the wallet thinks it owns, and drop "simulation leases".
// The SDK reserves the notes it picks for 120 s every time a transaction is BUILT (even for a simulation),
// so a second Simulate within 2 minutes sees "no spendable note" (WALLET_INSUFFICIENT_BALANCE requested 1 / available 0).
import { SOL_MINT, type Wallet } from "@heliuslabs/spr";

const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
export const solStr = (l: bigint) => (Number(l) / 1e9).toFixed(6);

export function releaseLeases(wallet: Wallet) {
  const w = wallet as any;
  try { for (const r of w._activeReservations(BigInt(Date.now()))) w._releaseReservation(r.id); } catch { /* best effort */ }
}

export interface NoteRow { amount: bigint; mint: string; spent: boolean; reserved: boolean; leaf: string; nullifier: string }
export function walletNotes(wallet: Wallet): NoteRow[] {
  const w = wallet as any;
  let reserved = new Set<string>();
  try { reserved = new Set(w._reservedUtxoKeys(BigInt(Date.now()))); } catch { /* ignore */ }
  return (wallet.utxos() as any[]).map((e) => ({
    amount: e.utxo.amount as bigint, mint: String(e.utxo.asset), spent: !!e.spent,
    reserved: reserved.has(hex(e.outputContext.hash)), leaf: String(e.outputContext.leafIndex), nullifier: hex(e.nullifier),
  }));
}

/** The wallet's own unspent notes, sent to the LOCAL simulator so it can name which of them a tx spends. */
export function walletNotesForSim(wallet: Wallet) {
  return walletNotes(wallet).filter((n) => !n.spent).map((n) => ({ nullifier: n.nullifier, amount: n.amount.toString(), mint: n.mint }));
}

export function notesTable(wallet: Wallet, lastSynced: bigint | number | null, esc: (s: unknown) => string): string {
  const rows = walletNotes(wallet);
  return `<table><tr><th>note (leaf)</th><th>amount</th><th>state</th></tr>${rows.map((n) =>
    `<tr><td>${esc(n.leaf)}</td><td>${n.mint === SOL_MINT ? solStr(n.amount) + " SOL" : n.amount + " of " + esc(n.mint)}</td><td>${n.spent ? "spent" : n.reserved ? "reserved by a recent Simulate (releases itself in 2 min, or press Resync)" : "spendable"}</td></tr>`).join("") || '<tr><td colspan="3">no notes known to this wallet</td></tr>'}</table>
    <div class="mut">wallet last synced: ${lastSynced != null ? esc(String(lastSynced)) : "unknown"}</div>`;
}
