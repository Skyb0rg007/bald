//! Public producer inspection, including regular archives; setup is untimed.
use bald_llvm_irsymtab::{HEADER_SIZE, archive_producer_major, producer_major};
use bald_test_support_bitcode::{Writer, bitcode_with_symtab};
use std::{hint::black_box, time::Instant};

fn identified() -> Vec<u8> {
    let mut block = Writer::default();
    block.bits(3, 3);
    block.vbr(1, 6);
    block.vbr(10, 6);
    for &b in b"LLVM23.1.4" {
        block.vbr(u64::from(b), 6);
    }
    block.end();
    let mut file = Writer::bitcode();
    file.block(13, &block.bytes);
    file.bytes
}
fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("identified");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(1000);
    let archive = case.starts_with("archive-");
    let bytes = if archive {
        let mut bytes = b"!<arch>\n".to_vec();
        let bitcode = identified();
        for i in 0..1024 {
            let body: &[u8] =
                if case == "archive-bitcode" || (case == "archive-mixed" && i % 16 == 0) {
                    &bitcode
                } else {
                    b"\x7fELF\0native"
                };
            bytes.extend_from_slice(
                format!(
                    "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                    format!("m{i:06}.o/"),
                    0,
                    0,
                    0,
                    644,
                    body.len()
                )
                .as_bytes(),
            );
            bytes.extend_from_slice(body);
            if body.len() % 2 == 1 {
                bytes.push(b'\n');
            }
        }
        bytes
    } else if case.ends_with(".bc") {
        std::fs::read(case).unwrap()
    } else {
        match case {
            "empty" => Vec::new(),
            "native" => b"\x7fELF\0native".to_vec(),
            "fallback" => {
                let version = b"23.1.4";
                let mut table = vec![0; HEADER_SIZE];
                table[..4].copy_from_slice(&3u32.to_le_bytes());
                table[8..12].copy_from_slice(&(version.len() as u32).to_le_bytes());
                table[16..20].copy_from_slice(&1u32.to_le_bytes());
                bitcode_with_symtab(&table, version)
            }
            "apple" => include_bytes!("../tests/fixtures/apple-arm64-probe-stack.bc").to_vec(),
            _ => identified(),
        }
    };
    let run = || {
        if archive {
            archive_producer_major(black_box(&bytes))
        } else {
            producer_major(black_box(&bytes))
        }
    };
    let fingerprint = run().map_or(0, |v| u64::from(v) * 2 + 1);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"ns\":{},\"bytes\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        bytes.len()
    );
}
