//! Every name of the corpus demangles exactly as lld-link 23.1.1 printed it
//! in a `/lldmap`. The corpus is every MSVC-mangled symbol MSVC 14.51's
//! libcpmt, libconcrt and msvcprt define, paired with lld-link's name;
//! lines whose two columns match are names lld leaves mangled.
//! `scripts/msvc-demangle-corpus.py` regenerates or rechecks it.

use bald_msvc_demangle::Demangler;
use std::io::Read;

fn corpus() -> String {
    let compressed: &[u8] = include_bytes!("data/lld-link-23.1.1.tsv.zst");
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(compressed).unwrap();
    let mut text = String::new();
    decoder.read_to_string(&mut text).unwrap();
    text
}

#[test]
fn corpus_matches_lld_link() {
    let text = corpus();
    let mut demangler = Demangler::new();
    let mut out = Vec::new();
    let mut lines = 0;
    let mut mismatches = Vec::new();
    for line in text.lines() {
        let (mangled, expected) = line.split_once('\t').unwrap();
        out.clear();
        if !demangler.demangle(mangled.as_bytes(), &mut out) {
            out.extend_from_slice(mangled.as_bytes());
        }
        if out != expected.as_bytes() {
            mismatches.push(format!(
                "{mangled}\n  lld:  {expected}\n  bald: {}",
                String::from_utf8_lossy(&out)
            ));
        }
        lines += 1;
    }
    assert!(lines > 12_000, "{lines} lines");
    assert!(
        mismatches.is_empty(),
        "{} of {lines} differ:\n{}",
        mismatches.len(),
        mismatches[..mismatches.len().min(20)].join("\n")
    );
}

/// Mutations of real names never panic, hang or blow up; a deterministic
/// xorshift drives them.
#[test]
fn mutated_names_never_panic() {
    let text = corpus();
    let names: Vec<&[u8]> = text
        .lines()
        .map(|line| line.split_once('\t').unwrap().0.as_bytes())
        .collect();
    let alphabet = b"?@$0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcxyz<>.";
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut random = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut demangler = Demangler::new();
    let mut out = Vec::new();
    let mut name = Vec::new();
    for _ in 0..200_000 {
        name.clear();
        name.extend_from_slice(names[random() as usize % names.len()]);
        for _ in 0..1 + random() % 4 {
            let at = random() as usize % (name.len() + 1);
            match random() % 5 {
                0 if at < name.len() => {
                    name.remove(at);
                }
                1 => name.insert(at, alphabet[random() as usize % alphabet.len()]),
                2 if at < name.len() => name[at] = alphabet[random() as usize % alphabet.len()],
                3 => name.truncate(at),
                _ => {
                    // Splice in a piece of another name.
                    let other = names[random() as usize % names.len()];
                    let from = random() as usize % other.len();
                    let len = (random() as usize % 24).min(other.len() - from);
                    let piece = other[from..from + len].to_vec();
                    name.splice(at..at, piece);
                }
            }
        }
        out.clear();
        demangler.demangle(&name, &mut out);
    }
}
