//! The devnet Solana Privacy Program ELF loads into the local fork.
use std::path::Path;

#[test]
fn spp_program_loads_into_litesvm() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/shielded_pool_program.so");
    let test = spr_program_test::SprProgramTest::with_program_path(&path).expect("load SPP ELF");
    assert!(test.svm.get_account(&test.program_id).unwrap().executable);
}
