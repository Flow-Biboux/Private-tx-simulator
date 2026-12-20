//! Local dashboard: try Helius Privacy token flows with and without simulation.
//!   cargo run --bin ptxsim_dash            -> http://127.0.0.1:8787 (live, local fork)
//!   cargo run --bin ptxsim_dash -- --snapshot out.html   -> static page with recorded runs
//! Proof-skipping mode: no ZK proof, local LiteSVM fork, nothing leaves the machine.
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;

use private_tx_sim::{
    simprover::SimProver,
    spp::SppFork,
    spp_private::{Asset, PrivateReport, Target},
};
use serde_json::{json, Value};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use spr_keypair::ShieldedKeypair;

const NAMES: [&str; 3] = ["alice", "bob", "carol"];

struct User {
    kp: Keypair,
    sh: ShieldedKeypair,
    ata: Pubkey,
}

struct World {
    fork: SppFork,
    mint: Pubkey,
    users: Vec<User>,
}

fn idx(name: &str) -> usize {
    NAMES.iter().position(|n| *n == name).unwrap_or(0)
}

fn new_world() -> Result<World, String> {
    let elf = std::env::var("PTXSIM_ELF").unwrap_or_else(|_| "fixtures/shielded_pool_program.sim.so".into());
    let mut fork = SppFork::new(Path::new(&elf)).map_err(|e| e.to_string())?;
    let mint = fork.create_spl_asset().map_err(|e| e.to_string())?;
    let mut users = Vec::new();
    for (i, _) in NAMES.iter().enumerate() {
        let kp = Keypair::new();
        let sh = ShieldedKeypair::from_keypair(&kp).map_err(|e| e.to_string())?;
        fork.fund(&kp.pubkey(), 10_000_000_000).map_err(|e| e.to_string())?;
        let ata = fork.create_ata(&mint, &kp.pubkey()).map_err(|e| e.to_string())?;
        // alice 1000 public tokens, bob 500, carol 0
        let amt = [1000u64, 500, 0][i];
        if amt > 0 {
            fork.hx().mint_to(&mint, &ata, amt).map_err(|e| e.to_string())?;
        }
        users.push(User { kp, sh, ata });
    }
    Ok(World { fork, mint, users })
}

fn state(w: &World) -> Value {
    let rows: Vec<Value> = NAMES
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let u = &w.users[i];
            let s = w.fork.shielded_balance(&u.kp, Asset::Spl(w.mint)).unwrap_or_default();
            json!({"name": n, "public": w.fork.public_balance(&u.ata, Asset::Spl(w.mint)),
                   "shielded": s.amount, "notes": s.notes})
        })
        .collect();
    json!({ "users": rows })
}

fn delta(label: &str, b: u64, a: Option<u64>) -> Value {
    json!({"label": label, "before": b, "after": a})
}

fn private_json(r: &PrivateReport, who: &str, to: Option<&str>, blind: bool) -> Value {
    let accounts: Vec<String> = r
        .sim
        .accounts
        .iter()
        .filter(|d| d.pre.as_ref().map_or(true, |p| p.lamports != d.post.lamports || p.data != d.post.data))
        .map(|d| d.address.to_string())
        .collect();
    let mut rows = vec![];
    if !blind {
        rows.push(delta(&format!("{who} shielded"), r.sender_before.amount, r.sender_after.map(|s| s.amount)));
        if let (Some(b), Some(a)) = (r.recipient_before, r.recipient_after) {
            rows.push(delta(&format!("{} shielded", to.unwrap_or("recipient")), b.amount, a.map(|s| s.amount)));
        }
        if let (Some(b), a) = (r.public_before, r.public_after) {
            rows.push(delta(&format!("{who} public tokens"), b, a));
        }
    }
    json!({"ok": r.sim.success, "error": r.sim.error, "cu": r.sim.compute_units, "fee": r.sim.fee,
           "rows": rows, "changed_accounts": accounts, "logs": r.sim.logs})
}

fn act(w: &mut World, req: &Value) -> Value {
    let s = |k: &str| req[k].as_str().unwrap_or("").to_string();
    let (action, mode) = (s("action"), s("mode"));
    let amount = req["amount"].as_u64().unwrap_or(0);
    let from = idx(&s("from"));
    let to = idx(&s("to"));
    let (fname, tname) = (NAMES[from], NAMES[to]);
    let blind = mode == "send_blind";
    let apply = mode != "simulate";
    let mint = w.mint;
    let err = |m: String| json!({"ok": false, "error": m, "rows": [], "changed_accounts": [], "logs": [], "cu": 0, "fee": 0, "blocked_before_send": !blind});
    match action.as_str() {
        "shield" => {
            let (u, ata) = (&w.users[from], w.users[from].ata);
            let rep = w.fork.simulate_shield_spl(&u.kp, &mint, &ata, amount, &u.sh);
            let rep = match rep { Ok(r) => r, Err(e) => return err(e.to_string()) };
            let ok = rep.sim.success;
            let mut rows = vec![];
            if !blind {
                if let Some((b, a)) = &rep.spl {
                    rows.push(delta(&format!("{fname} public tokens"), b.public_amount, a.as_ref().map(|x| x.public_amount)));
                    rows.push(delta(&format!("{fname} shielded"), b.shielded_amount, a.as_ref().map(|x| x.shielded_amount)));
                }
            }
            let out = json!({"ok": ok, "error": rep.sim.error, "cu": rep.sim.compute_units, "fee": rep.sim.fee, "rows": rows, "logs": rep.sim.logs, "changed_accounts": []});
            if apply && ok {
                let u = &w.users[from];
                if let Err(e) = w.fork.commit_shield_spl(&u.kp.insecure_clone(), &mint, &u.ata, amount, &u.sh) {
                    return err(e.to_string());
                }
            }
            out
        }
        "transfer" | "unshield" => {
            let kp = w.users[from].kp.insecure_clone();
            let dest_pk = w.users[from].kp.pubkey();
            let res = {
                let target_sh;
                let target = if action == "transfer" {
                    target_sh = &w.users[to].sh;
                    Target::Shielded { recipient: target_sh, view_as_recipient: true }
                } else {
                    Target::Public(dest_pk)
                };
                if apply {
                    w.fork.simulate_and_apply(&kp, Asset::Spl(mint), amount, target, SimProver)
                } else {
                    w.fork.simulate_private(&kp, Asset::Spl(mint), amount, target, SimProver)
                }
            };
            match res {
                Ok(r) => private_json(&r, fname, if action == "transfer" { Some(tname) } else { None }, blind),
                Err(e) => err(format!("could not build the transaction: {e}")),
            }
        }
        _ => err("unknown action".into()),
    }
}

fn body_of(buf: &[u8]) -> (String, String, Vec<u8>) {
    let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").map_or(buf.len(), |p| p + 4);
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut it = head.lines().next().unwrap_or("").split_whitespace();
    (it.next().unwrap_or("").into(), it.next().unwrap_or("").into(), buf[head_end..].to_vec())
}

fn respond(stream: &mut std::net::TcpStream, ctype: &str, body: &str) {
    let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}", body.len());
}

const PAGE: &str = include_str!("../../dashboard/index.html");

/// A fixed script run twice through the real engine: once blind, once checked.
fn snapshot() -> Result<Value, String> {
    let steps = [
        json!({"action":"shield","from":"alice","amount":100}),
        json!({"action":"transfer","from":"alice","to":"bob","amount":10}),
        json!({"action":"transfer","from":"alice","to":"carol","amount":25}),
        json!({"action":"transfer","from":"alice","to":"bob","amount":500}),
        json!({"action":"unshield","from":"bob","amount":4}),
    ];
    let mut out = vec![];
    for mode in ["send_blind", "send_checked"] {
        let mut w = new_world()?;
        let mut runs = vec![json!({"state": state(&w)})];
        for st in &steps {
            let mut r = st.clone();
            r["mode"] = json!(mode);
            let res = act(&mut w, &r);
            runs.push(json!({"req": st, "res": res, "state": state(&w)}));
        }
        out.push(json!({"mode": mode, "runs": runs}));
    }
    Ok(Value::Array(out))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--snapshot") {
        let snap = snapshot()?;
        let page = PAGE.replace("/*SNAPSHOT*/null", &snap.to_string());
        std::fs::write(args.get(2).map(String::as_str).unwrap_or("snapshot.html"), page)?;
        println!("snapshot written");
        return Ok(());
    }
    let mut w = new_world()?;
    let l = TcpListener::bind("127.0.0.1:8787")?;
    println!("dashboard: http://127.0.0.1:8787  (local fork, proof-skipping mode)");
    for stream in l.incoming() {
        let Ok(mut stream) = stream else { continue };
        let mut buf = vec![0u8; 65536];
        let n = stream.read(&mut buf).unwrap_or(0);
        buf.truncate(n);
        let (method, path, body) = body_of(&buf);
        match (method.as_str(), path.as_str()) {
            ("GET", "/") => respond(&mut stream, "text/html", &PAGE.replace("/*SNAPSHOT*/null", "null")),
            ("GET", "/api/state") => respond(&mut stream, "application/json", &state(&w).to_string()),
            ("POST", "/api/reset") => {
                match new_world() { Ok(nw) => w = nw, Err(e) => eprintln!("{e}") }
                respond(&mut stream, "application/json", &state(&w).to_string());
            }
            ("POST", "/api/act") => {
                let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let mut res = act(&mut w, &req);
                res["state"] = state(&w);
                respond(&mut stream, "application/json", &res.to_string());
            }
            _ => respond(&mut stream, "text/plain", "not found"),
        }
    }
    Ok(())
}
