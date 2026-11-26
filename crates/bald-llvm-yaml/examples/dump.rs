//! Print the node walk of NUL-separated inputs on stdin, for comparison with
//! LLVM's (scripts/generate-llvm-yaml-cases.py --compare).
use std::io::{Read, Write};

include!("../tests/llvm/dump.rs");

fn main() {
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    let mut stdout = std::io::stdout().lock();
    let mut cases: Vec<&[u8]> = input.split(|&b| b == 0).collect();
    cases.pop();
    for case in cases {
        let text = std::str::from_utf8(case).expect("inputs are UTF-8");
        stdout.write_all(dump(text).as_bytes()).unwrap();
        stdout.write_all(b"\0").unwrap();
    }
}
