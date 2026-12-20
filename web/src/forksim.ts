// Local fork simulation in the browser: fetch ONLY the accounts the transaction touches (+ the pool program
// from its programdata), then execute the real transaction in LiteSVM compiled to WebAssembly.
import { getCompiledTransactionMessageDecoder, getAddressDecoder, address, type Transaction } from "@solana/kit";
import init, { simulate } from "./ptxsim/ptxsim_wasm.js";
import wasmUrl from "./ptxsim/ptxsim_wasm_bg.wasm?url";

let ready: Promise<unknown> | null = null;
const elfCache = new Map<string, string>(); // programdata base64 ELF per program, kept for the tab's life

const b64 = (bytes: Uint8Array): string => {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
};

export interface ForkResult {
  success: boolean;
  error: string | null;
  compute_units: number;
  logs: string[];
  diffs: { address: string; lamports_before: number; lamports_after: number; data_changed: boolean }[];
  inner_instruction_data: string[];
}
export interface ForkTimings {
  wasmInitMs: number; rpcMs: number; execMs: number; totalMs: number;
  accountsFetched: number; bytesFetched: number; programBytesFetched: number; wasmBytes: number;
}

export async function forkSimulate(client: any, tx: Transaction, txBase64: string, fundPayer: string): Promise<{ result: ForkResult; t: ForkTimings }> {
  const t0 = performance.now();
  if (!ready) ready = init({ module_or_path: wasmUrl });
  const wasmBytes = Number((await (await fetch(wasmUrl, { method: "HEAD" })).headers.get("content-length")) ?? 0);
  await ready;
  const t1 = performance.now();

  const compiled = getCompiledTransactionMessageDecoder().decode((tx as any).messageBytes);
  const keys: string[] = [...compiled.staticAccounts];
  const rpcStart = performance.now();
  const got = (await client.solanaRpc.getMultipleAccounts(keys.map((k) => address(k)), { encoding: "base64" }).send()).value as any[];
  let bytesFetched = 0, programBytes = 0;
  const accounts = got.map((a, i) => {
    if (!a) return null;
    const dataB64 = a.data[0] as string;
    bytesFetched += dataB64.length;
    return { address: keys[i], lamports: Number(a.lamports), owner: a.owner as string, executable: !!a.executable, data_b64: dataB64 };
  });
  const programs: [string, string][] = [];
  for (const a of accounts) {
    if (a && a.executable && a.owner.startsWith("BPFLoaderUpgradeab1e")) {
      if (!elfCache.has(a.address)) {
        const pdAddr = getAddressDecoder().decode(Uint8Array.from(atob(a.data_b64), (c) => c.charCodeAt(0)).subarray(4, 36));
        const pd = (await client.solanaRpc.getAccountInfo(pdAddr, { encoding: "base64" }).send()).value as any;
        const raw = Uint8Array.from(atob(pd.data[0]), (c) => c.charCodeAt(0)).subarray(45);
        programBytes += raw.length;
        elfCache.set(a.address, b64(raw));
      }
      programs.push([a.address, elfCache.get(a.address)!]);
    }
  }
  const slot = Number((await client.solanaRpc.getSlot().send()) as bigint);
  const bt = await client.solanaRpc.getBlockTime(BigInt(slot)).send().catch(() => null);
  const rpcMs = performance.now() - rpcStart;

  const execStart = performance.now();
  const out = JSON.parse(simulate(JSON.stringify({
    tx: txBase64, accounts, programs, slot, unix_timestamp: bt ? Number(bt) : Math.floor(Date.now() / 1000), fund: fundPayer,
  }))) as ForkResult;
  const execMs = performance.now() - execStart;
  return {
    result: out,
    t: { wasmInitMs: t1 - t0, rpcMs, execMs, totalMs: performance.now() - t0, accountsFetched: accounts.filter(Boolean).length, bytesFetched, programBytesFetched: programBytes, wasmBytes },
  };
}
