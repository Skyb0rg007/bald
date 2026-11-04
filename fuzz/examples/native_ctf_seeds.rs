//! Generate valid both-endian graph/wire seeds for the two native CTF targets.
use bald_ctf_types::Limits;
use bald_ctf_validate::validate;
use bald_ctf_write::write;
use bald_fuzz::native_ctf_structured::container;
use std::path::PathBuf;

fn main() {
    let root = PathBuf::from(std::env::args_os().nth(1).expect("usage: native_ctf_seeds OUTPUT_DIRECTORY"));
    let graphs = root.join("structured");
    let wire = root.join("wire");
    std::fs::create_dir_all(&graphs).unwrap();
    std::fs::create_dir_all(&wire).unwrap();
    let mut state = 20261103_u64;
    let mut valid = 0;
    for index in 0..512 {
        let mut bytes = vec![0_u8; 256];
        for byte in &mut bytes {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            *byte = (state >> 32) as u8;
        }
        if index < 120 {
            // Explicitly cover every kind/endian/hierarchy/labels combination.
            bytes[..7].copy_from_slice(&[
                1,
                ((index / 15) & 1) as u8,
                ((index / 30) % 2) as u8,
                (index / 60) as u8,
                (index % 15) as u8,
                1,
                1,
            ]);
        }
        std::fs::write(graphs.join(format!("{index:03}.graph")), &bytes).unwrap();
        for variant in [0, 1] {
            let model = container(&bytes, variant);
            if validate(&model, Limits::default()).is_ok() {
                let encoded = write(&model, Limits::default()).unwrap();
                std::fs::write(wire.join(format!("{index:03}-{variant}.ctf")), encoded).unwrap();
                valid += 1;
            }
        }
    }
    println!("512 structured seeds, {valid} validated native wire seeds");
}
