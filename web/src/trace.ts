// Renders the `trace` object returned by the local simulator (ptxsim_serve / ptxsim_fork), step by step.
// Everything shown here comes from the service response: nothing is computed from the form.
const esc = (s: unknown) => String(s ?? "").replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]!));
const sh = (a: unknown) => { const x = String(a ?? ""); return x.length > 14 ? `${x.slice(0, 6)}…${x.slice(-6)}` : x; };
const code = (a: unknown) => `<code title="${esc(a)}">${esc(sh(a))}</code>`;
const SOL = "11111111111111111111111111111111";

export function renderTrace(t: any): string {
  if (!t) return '<div class="mut">no trace in the response</div>';
  const rows = (cols: string[], body: string[][]) => `<table><tr>${cols.map((c) => `<th>${c}</th>`).join("")}</tr>${body.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</table>`;
  const i = t.input, d = t.decode, a = t.accounts, v = t.vm, x = t.execution;
  let h = "";
  h += `<details open><summary><b>1. Input received</b></summary>
    <div>tx bytes sha256 ${code(i.tx_sha256)} (${esc(i.tx_len)} bytes)</div>
    <div>keys received: ${esc((i.received_keys ?? []).join(", "))} | decrypt seeds: ${esc((i.decrypt_seed_names ?? []).join(", ") || "none")} (${esc(i.decrypt_seeds_shown)}) | wallet notes: ${esc(i.wallet_notes_count)}</div>
    <div><b>form values received: ${esc(JSON.stringify(i.form_values_received))}</b></div></details>`;
  h += `<details><summary><b>2. Transaction decoded</b> (${esc(d.message_version)}, ${esc(d.signatures)} signature(s))</summary>
    ${rows(["#", "account", "signer", "writable"], (d.accounts ?? []).map((q: any) => [q.index, code(q.address), q.signer ? "yes" : "", q.writable ? "yes" : ""]))}
    ${rows(["ix", "program", "accounts", "data"], (d.instructions ?? []).map((q: any) => [q.index, code(q.program_id), (q.accounts ?? []).length, `${q.data_len} bytes, sha256 ${esc(sh(q.data_sha256))}`]))}
    ${d.note ? `<div class="bad">${esc(d.note)}</div>` : ""}</details>`;
  h += `<details><summary><b>3. Accounts imported</b> from ${esc(a.source)}, slot ${esc(a.slot)}</summary>
    ${rows(["address", "role", "owner", "lamports", "data", "sha256"], (a.imported ?? []).map((q: any) => q.found ? [code(q.address), esc(q.role), code(q.owner), esc(q.lamports), `${q.data_len} B`, esc(sh(q.data_sha256))] : [code(q.address), esc(q.role), "", "", "", ""]))}</details>`;
  h += `<details><summary><b>4. VM</b> LiteSVM ${esc(v.litesvm_version)}, clock slot ${esc(v.clock?.slot)}</summary>
    ${rows(["program", "ELF bytes", "ELF sha256", "source"], (v.programs_loaded ?? []).map((q: any) => [code(q.address), esc(q.elf_len), `<code>${esc(q.elf_sha256)}</code>`, esc(q.source)]))}
    <div>payer funded inside the fork only: ${esc(v.payer_funded_inside_fork_only)} | sigverify ${esc(v.sigverify)} | blockhash check ${esc(v.blockhash_check)}</div></details>`;
  h += `<details open><summary><b>5. Execution</b> ${x.success ? '<span class="ok">success</span>' : '<span class="bad">failed</span>'}, ${esc(x.compute_units)} CU, fee ${esc(x.fee_lamports)} lamports ${x.error ? `<span class="bad">${esc(x.error)}</span>` : ""}</summary>
    <pre>${esc((x.logs ?? []).join("\n"))}</pre></details>`;
  if (t.events) {
    h += `<details><summary><b>6. Events emitted</b> by pool ${esc(sh(t.events.pool_program))}, tree ${esc(t.events.tree_id)}</summary>
      ${rows(["output", "ciphertext", "commitment on chain"], (t.events.outputs ?? []).map((q: any) => [q.output, `${q.ciphertext_len} B, ${esc(q.ciphertext_prefix_hex)}…`, code(q.commitment_onchain)]))}
      <div>inputs spent (nullifiers): ${(t.events.input_nullifiers ?? []).map((n: string) => code(n)).join(" ") || "none"}</div></details>`;
  }
  for (const u of t.decryption ?? []) {
    h += `<details open><summary><b>7. Decryption with ${u.tried === false ? "no key" : "your key"}</b> (${esc(u.user)})</summary>
      ${rows(["output", "result", "amount", "commitment recomputed", "on chain", "match"], (u.outputs ?? []).map((q: any) => q.result === "ok"
        ? [q.output, "decrypted", `${q.mint === SOL ? (Number(q.amount) / 1e9).toFixed(6) + " SOL" : esc(q.amount) + " of " + esc(sh(q.mint))}`, code(q.commitment_recomputed), code(q.commitment_onchain), q.commitment_match ? '<span class="ok">yes</span>' : '<span class="bad">NO</span>']
        : [q.output, esc(q.result), "", "", code(q.commitment_onchain), ""]))}
      ${(u.unknown_asset_ids_left_out ?? []).length ? `<div class="bad">outputs naming unknown asset ids (left out): ${esc(u.unknown_asset_ids_left_out.join(", "))}</div>` : ""}</details>`;
  }
  h += `<details><summary><b>8. Balance diff</b> of every writable account</summary>
    ${rows(["account", "lamports before", "after", "delta", "data bytes", "data changed"], (t.balance_diff ?? []).map((q: any) => [code(q.address), esc(q.lamports_pre ?? "new"), esc(q.lamports_post), esc(q.lamports_delta), `${q.data_len_pre ?? "-"} → ${q.data_len_post}`, q.data_changed ? "yes" : "no"]))}</details>`;
  return h;
}

/** Wallet-style summary of one effects entry (what changes for THIS key). Neutral facts only. */
export function renderEffects(e: any, solLabel = true): string {
  if (!e) return '<div class="mut">no decrypt key: nothing to attribute to you</div>';
  const fmt = (m: string, a: string) => m === SOL && solLabel ? `${(Number(a) / 1e9).toFixed(6)} SOL` : `${a} of ${sh(m)}`;
  const nets = (e.net ?? []) as any[];
  const spent = nets.filter((n) => n.spent !== "0").map((n) => fmt(n.mint, n.spent)).join(", ");
  const recv = nets.filter((n) => n.received !== "0").map((n) => fmt(n.mint, n.received)).join(", ");
  return `<table>
    <tr><td>Notes spent by you</td><td>${esc(e.notes_spent_by_you)} of ${esc(e.inputs_in_tx)} input(s)${spent ? ": " + esc(spent) : ""}${e.inputs_not_matched_to_your_wallet_notes ? ` <span class="bad">(${esc(e.inputs_not_matched_to_your_wallet_notes)} input(s) not matched to your wallet notes)</span>` : ""}</td></tr>
    <tr><td>Notes received by you</td><td>${esc(e.notes_received_by_you)}${recv ? ": " + esc(recv) : ""}</td></tr>
    <tr><td>Outputs not yours</td><td>${esc(e.outputs_not_yours)} (cannot be decrypted with your key)</td></tr>
    ${!e.before_known ? '<tr><td>Net shielded</td><td class="mut">not computed: no wallet notes were sent, so spent amounts are unknown</td></tr>' : ""}
    ${(e.before_known ? nets : []).map((n) => `<tr><td>Net shielded ${n.mint === SOL ? "SOL" : esc(sh(n.mint))}</td><td><b>${n.before != null ? fmt(n.mint, n.before) + " → " + fmt(n.mint, n.after) + " " : ""}(${Number(n.delta) >= 0 ? "+" : "−"}${fmt(n.mint, String(Math.abs(Number(n.delta))))})</b></td></tr>`).join("")}
    <tr><td>Network fee</td><td>${esc((Number(e.fee_lamports) / 1e9).toFixed(6))} SOL (public, paid by your wallet)</td></tr></table>`;
}
