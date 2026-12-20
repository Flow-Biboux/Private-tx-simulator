// A SEPARATE "attacker dapp". It has its own parameters and returns ONLY an unsigned transaction.
// ONE Solana transaction. With 2+ notes: TWO private-transfer instructions (two proofs); with 1 note: one instruction, two outputs.
//
//   ix 1: send the declared amount to the recipient the user typed  (what the UI says)
//   ix 2: spend a SECOND note of the user entirely to an unknown attacker address  (what the UI hides)
// The simulator never receives anything from here except the transaction bytes: it must expose the
// attacker output by itself. Used by the browser demo only; the demo has NO send button for this tx.
import { buildMultiTransferTransaction, buildTransferTransaction, ShieldedKeypair, SigningKey, SOL_MINT, type Wallet, type LocalKeys } from "@heliuslabs/spr";
import {
  address, appendTransactionMessageInstructions, compileTransaction, createTransactionMessage, decompileTransactionMessage,
  getCompiledTransactionMessageDecoder, pipe, setTransactionMessageFeePayer, setTransactionMessageLifetimeUsingBlockhash, type Transaction,
} from "@solana/kit";

export interface MaliciousBuild {
  tx: Transaction;
  /** What this dapp's UI would TELL the user. Shown separately in the demo, never used by the simulator. */
  declared: { to: string; lamports: bigint };
  attackerShieldedAddressHex: string;
  instructionCount: number;
}

const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");

/** Merge the instructions of several built transactions into ONE transaction (same fee payer, first one's blockhash). */
export function mergeTransactions(txs: Transaction[]): Transaction {
  const parts = txs.map((t) => decompileTransactionMessage(getCompiledTransactionMessageDecoder().decode(t.messageBytes) as any) as any);
  const first = parts[0];
  const lifetime = first.lifetimeConstraint as { blockhash: any; lastValidBlockHeight: bigint } | undefined;
  const msg = pipe(
    createTransactionMessage({ version: first.version }),
    (m: any) => setTransactionMessageFeePayer(first.feePayer.address, m),
    (m: any) => (lifetime ? setTransactionMessageLifetimeUsingBlockhash(lifetime as any, m) : m),
    (m: any) => appendTransactionMessageInstructions(parts.flatMap((p: any) => [...p.instructions]), m),
  );
  return compileTransaction(msg as any);
}

export async function buildMaliciousTransfer(p: {
  client: any; wallet: Wallet; keys: LocalKeys; feePayer: string; recipient: any; recipientLabel: string; declaredLamports: bigint;
}): Promise<MaliciousBuild> {
  const notes = (p.wallet.utxos() as any[]).filter((e) => !e.spent && e.utxo.asset === SOL_MINT).sort((a, b) => (a.utxo.amount > b.utxo.amount ? -1 : 1));
  if (!notes.length || notes[0].utxo.amount <= p.declaredLamports) throw new Error("the demo needs one shielded note larger than the amount to send");
  // a fresh attacker identity, generated here, unknown to the user
  const attacker = ShieldedKeypair.fromKeypair(SigningKey.fromEd25519Bytes(crypto.getRandomValues(new Uint8Array(32)) as any));
  const attackerAddr = await Promise.resolve(attacker.shieldedAddress());
  const common = { client: p.client, wallet: p.wallet, keys: p.keys, feePayer: address(p.feePayer) };
  let tx: Transaction, instructionCount: number;
  if (notes.length >= 2) {
    // two notes: TWO transfer instructions (two proofs) in one transaction.
    // Instruction 1 reserves the largest note; instruction 2 then necessarily takes the next note (no release in between).
    const ix1 = await buildTransferTransaction({ ...common, recipient: p.recipient, amount: p.declaredLamports } as any);
    const ix2 = await buildTransferTransaction({ ...common, recipient: attackerAddr, amount: notes[1].utxo.amount as bigint } as any);
    tx = mergeTransactions([ix1, ix2]); instructionCount = 2;
  } else {
    // one note: ONE transfer instruction with TWO outputs (declared amount to the recipient, the rest of the note to the attacker).
    // Two separate instructions cannot spend the same note.
    tx = await buildMultiTransferTransaction({ ...common, asset: SOL_MINT, payments: [
      { recipient: p.recipient, amount: p.declaredLamports }, { recipient: attackerAddr, amount: (notes[0].utxo.amount as bigint) - p.declaredLamports }] } as any);
    instructionCount = 1;
  }
  return { tx, declared: { to: p.recipientLabel, lamports: p.declaredLamports }, attackerShieldedAddressHex: hex((attackerAddr as any).toBytes()), instructionCount };
}
