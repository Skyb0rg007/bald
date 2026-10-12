//! Every name of the corpus demangles exactly as libiberty (GNU ld's
//! demangler, through libstdc++'s `__cxa_demangle`) spells it: all of
//! libstdc++'s names and a sample of LLVM's, Clang's, Boost's and Qt's.
//! Lines whose two columns match are names libiberty rejects.
//! `scripts/itanium-demangle-corpus.py` regenerates or rechecks it.

use std::io::Read;

fn corpus() -> String {
    let compressed: &[u8] = include_bytes!("data/libiberty.tsv.zst");
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(compressed).unwrap();
    let mut text = String::new();
    decoder.read_to_string(&mut text).unwrap();
    text
}

fn demangle(name: &str) -> String {
    bald_itanium_demangle::demangle(name.as_bytes()).unwrap_or_else(|| name.to_owned())
}

#[test]
fn corpus_matches_libiberty() {
    let text = corpus();
    let mut lines = 0;
    let mut mismatches = Vec::new();
    for line in text.lines() {
        let (mangled, expected) = line.split_once('\t').unwrap();
        let ours = demangle(mangled);
        if ours != expected {
            mismatches.push(format!(
                "{mangled}\n  libiberty: {expected}\n  bald:      {ours}"
            ));
        }
        lines += 1;
    }
    assert!(lines > 14_000, "{lines} lines");
    assert!(
        mismatches.is_empty(),
        "{} of {lines} differ:\n{}",
        mismatches.len(),
        mismatches[..mismatches.len().min(20)].join("\n")
    );
}

/// The special names version scripts select by prefix (`vtable for ns::*`).
#[test]
fn special_names_use_libiberty_prefixes() {
    for (mangled, expected) in [
        ("_ZTVN2ns1AE", "vtable for ns::A"),
        ("_ZTTN2ns1AE", "VTT for ns::A"),
        ("_ZTIN2ns1AE", "typeinfo for ns::A"),
        ("_ZTSN2ns1AE", "typeinfo name for ns::A"),
        ("_ZTFN2ns1AE", "typeinfo fn for ns::A"),
        (
            "_ZTCN2ns1BE0_NS_1AE",
            "construction vtable for ns::A-in-ns::B",
        ),
        ("_ZThn8_N2ns1B1fEv", "non-virtual thunk to ns::B::f()"),
        ("_ZTv0_n24_N2ns1B1fEv", "virtual thunk to ns::B::f()"),
        (
            "_ZTch0_h16_N2ns1B5cloneEv",
            "covariant return thunk to ns::B::clone()",
        ),
        ("_ZGVZN2ns1fEvE1x", "guard variable for ns::f()::x"),
        ("_ZGRN2ns1xE0", "reference temporary #0 for ns::x"),
        ("_ZTHN2ns1tE", "TLS init function for ns::t"),
        ("_ZTWN2ns1tE", "TLS wrapper function for ns::t"),
        ("_ZGTtN2ns1fEv", "transaction clone for ns::f()"),
        ("_ZN2ns1fEv.cold", "ns::f() [clone .cold]"),
        ("_ZNKSs4sizeEv", "std::string::size() const"),
        (
            "_ZNSsC1Ev",
            "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::basic_string()",
        ),
    ] {
        assert_eq!(demangle(mangled), expected, "{mangled}");
    }
}

/// An inheriting constructor is named after the base class it inherits
/// from, as libiberty names it. libiberty also skips over a base type that
/// fails to parse; such names are refused.
#[test]
fn inheriting_constructors_name_the_base() {
    for (mangled, expected) in [
        ("_ZN1BCI21AEi", "B::A(int)"),
        ("_ZN2ns7DerivedCI1NS_4BaseEEi", "ns::Derived::Base(int)"),
        ("_ZN1BCI2N2ns1AEEi", "B::A(int)"),
        ("_ZN1BCI1St6vectorIiSaIiEEEi", "B::vector(int)"),
        ("_ZN1BIiECI21AIiEEi", "B<int>::A(int)"),
        ("_Z1fN1ACI11BEi", "f(A::B, int)"),
    ] {
        assert_eq!(demangle(mangled), expected, "{mangled}");
    }
    for garbage in ["_ZN1ACI2NS1BrEi", "_ZN1ACI11xBEi", "_ZN1ACI141Ei"] {
        assert_eq!(demangle(garbage), garbage);
    }
}

/// A template parameter outside any template, even under `sizeof...`,
/// fails the name as in libiberty; in a generic lambda's parameters a
/// pack expansion stays unexpanded.
#[test]
fn template_parameters_need_a_template() {
    for garbage in [
        "_Z1fDTsZT_E",
        "_ZN1AIDTsZT_EE1fEv",
        "_ZN1AIiE1fEDTsZT_E",
        "_ZN5Outer5InnerIiDTsZT_EE1fIcEEvS1_IT_E",
    ] {
        assert_eq!(demangle(garbage), garbage);
    }
    for (mangled, expected) in [
        ("_Z1fIJiiEEvDTsZT_E", "void f<int, int>(decltype (2))"),
        ("_ZN1AIDTsZfp_EE1fEv", "A<decltype (0)>::f()"),
        (
            "_ZZ1fvENKUlDpT_E_clIJiEEEDaS0_",
            "auto f()::{lambda((auto:1)...)#1}::operator()<int>(int) const",
        ),
    ] {
        assert_eq!(demangle(mangled), expected, "{mangled}");
    }
}

/// Mutations of real names never panic or hang, and pathologically deep or
/// self-referencing names fail on a small stack instead of overflowing it.
#[test]
fn mutated_and_deep_names_are_refused_safely() {
    let text = corpus();
    let names: Vec<&[u8]> = text
        .lines()
        .map(|line| line.split_once('\t').unwrap().0.as_bytes())
        .collect();
    let alphabet = b"_0123456789ABCDEFGIJKLMNOPRSTUVXZabcdefghijlmnopqrstuvwxyz";
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut random = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut inputs = Vec::new();
    for _ in 0..100_000 {
        let mut name = names[random() as usize % names.len()].to_vec();
        for _ in 0..1 + random() % 3 {
            let at = 2 + random() as usize % (name.len() - 1);
            match random() % 4 {
                0 if at < name.len() => {
                    name.remove(at);
                }
                1 => name.insert(at, alphabet[random() as usize % alphabet.len()]),
                2 if at < name.len() => name[at] = alphabet[random() as usize % alphabet.len()],
                _ => name.truncate(at),
            }
        }
        inputs.push(name);
    }
    for depth in [100, 10_000, 100_000] {
        for (open, close) in [
            ("P", ""),
            ("N1aI", "EE"),
            ("PFv", "E"),
            ("J", "E"),
            ("Z", ""),
        ] {
            inputs.push(
                format!("_Z1fI{}i{}Evv", open.repeat(depth), close.repeat(depth)).into_bytes(),
            );
        }
        inputs.push(format!("_Z1fIX{}Li1EEEvv", "ng".repeat(depth)).into_bytes());
    }
    // Each substitution names the previous one twice: 2^60 characters.
    let mut doubling = String::from("_Z1fIN1aIiiEE");
    for i in 0..60 {
        let id = if i == 0 {
            String::new()
        } else {
            format!("{:X}", i - 1)
        };
        doubling += &format!("N1aIS{id}_S{id}_EE");
    }
    inputs.push((doubling + "Evv").into_bytes());
    std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(move || {
            for input in &inputs {
                let _ = bald_itanium_demangle::demangle(input);
            }
        })
        .unwrap()
        .join()
        .unwrap();
}
