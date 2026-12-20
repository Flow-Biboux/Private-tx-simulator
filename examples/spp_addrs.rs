//! Prints the pool accounts to dump for a realistic-state simulation.
use spr_interface::pda;
fn main() {
    println!("program      {}", pda::shielded_pool_program_id());
    println!("program_data {}", pda::program_data());
    println!("protocol_cfg {}", pda::protocol_config());
    println!("sol_interface {}", pda::sol_interface());
    println!("asset_counter {}", pda::spl_asset_counter());
    for id in 0..3u16 {
        println!("tree {id}       {}", pda::tree(id));
    }
}
