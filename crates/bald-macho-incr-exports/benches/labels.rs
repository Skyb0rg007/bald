//! Public lookup across single compressed edges of controlled lengths.
use bald_macho_incr_exports::flags;
use std::{hint::black_box, time::Instant};

fn fixture(len: usize) -> Vec<u8> {
    if len == 0 {
        return vec![2, 0, 1, 0];
    }
    let base = 2 + len + 1;
    let mut child = base + 1;
    loop {
        let size = ((usize::BITS - child.leading_zeros()).max(1) as usize).div_ceil(7);
        let next = base + size;
        if next == child {
            break;
        }
        child = next;
    }
    let mut trie = vec![0, 1];
    trie.resize(2 + len, b'x');
    trie.push(0);
    let mut offset = child;
    loop {
        let byte = (offset & 127) as u8;
        offset >>= 7;
        trie.push(byte | if offset == 0 { 0 } else { 128 });
        if offset == 0 {
            break;
        }
    }
    assert_eq!(trie.len(), child);
    trie.extend_from_slice(&[2, 0, 1, 0]);
    trie
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = &args[1];
    let fields: Vec<_> = case.split('-').collect();
    let len: usize = fields[0].parse().unwrap();
    let iterations: usize = args[2].parse().unwrap();
    let trie = fixture(len);
    let mut name = vec![b'x'; len];
    let expected = match fields[1] {
        "hit" => Some(0),
        "miss" => {
            name.push(b'y');
            None
        }
        "early" => {
            name = vec![b'y'];
            None
        }
        _ => panic!("unknown query"),
    };
    assert_eq!(flags(&trie, &name).unwrap(), expected);
    let run = || {
        flags(black_box(&trie), black_box(&name))
            .unwrap()
            .unwrap_or(16)
    };
    for _ in 0..3 {
        black_box(run());
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"size\":{},\"value\":{}}}",
        start.elapsed().as_nanos(),
        trie.len(),
        expected.unwrap_or(16)
    );
}
