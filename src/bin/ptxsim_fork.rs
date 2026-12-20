//! Fork simulator CLI: same code path as the browser service (`ptxsim_serve`), prints the full trace.
//!   HELIUS_API_KEY=... cargo run --bin ptxsim_fork -- --tx tx.b64 --seed-file seed.txt [--wallet-notes notes.json] [--cluster devnet] [--json]
//!   legacy:  cargo run --bin ptxsim_fork -- tx.json [devnet|mainnet]   (tx.json = fork input JSON)
//! --tx: file holding the base64 wire transaction (any tx bytes, no web form involved).
//! --seed-file: 64-hex ed25519 seed or base58 keypair, used ONLY to decrypt the simulated outputs locally.
use private_tx_sim::fork;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |n: &str| args.iter().position(|a| a == n).and_then(|i| args.get(i + 1)).cloned();
    let cluster = flag("--cluster").or_else(|| args.iter().find(|a| *a == "mainnet" || *a == "devnet").cloned()).unwrap_or("devnet".into());
    let key = std::env::var("HELIUS_API_KEY").unwrap_or_else(|_| { eprintln!("HELIUS_API_KEY not set"); std::process::exit(2) });
    let input = if let Some(tx) = flag("--tx") {
        let seed = flag("--seed-file").or_else(|| None);
        fork::input_from_files(&tx, seed.as_deref(), flag("--wallet-notes").as_deref())
    } else if let Some(f) = args.first().filter(|a| !a.starts_with("--")) {
        std::fs::read(f).map_err(|e| e.to_string()).and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
    } else { Err("usage: ptxsim_fork --tx <base64 file> [--seed-file <path>] [--wallet-notes <json>] [--cluster devnet|mainnet] [--json]".into()) };
    let input = input.unwrap_or_else(|e| { eprintln!("{e}"); std::process::exit(2) });
    match fork::run(&input, &cluster, &key) {
        Ok(r) => if args.iter().any(|a| a == "--json") { println!("{}", serde_json::to_string_pretty(&r).unwrap()) } else { print!("{}", fork::render_trace(&r)) },
        Err(e) => { eprintln!("FAILED: {e}"); std::process::exit(1) }
    }
}
