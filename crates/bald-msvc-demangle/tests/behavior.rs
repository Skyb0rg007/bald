use bald_msvc_demangle::{Demangler, demangle};
use std::io::Read;

fn corpus() -> String {
    let compressed = include_bytes!("data/lld-link-23.1.1.tsv.zst");
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(compressed.as_slice()).unwrap();
    let mut text = String::new();
    decoder.read_to_string(&mut text).unwrap();
    text
}

fn check_pairs(text: &str) -> usize {
    let mut state = Demangler::new();
    let mut count = 0;
    for line in text.lines() {
        let (input, expected) = line.split_once('\t').unwrap();
        let actual = demangle(input.as_bytes());
        assert_eq!(
            actual.as_deref().unwrap_or(input.as_bytes()),
            expected.as_bytes(),
            "{input}"
        );
        let mut out = b"prefix\0".to_vec();
        let success = state.demangle(input.as_bytes(), &mut out);
        if success {
            assert_eq!(&out[7..], expected.as_bytes(), "{input}");
        } else {
            assert_eq!(out, b"prefix\0", "rollback for {input}");
            assert_eq!(input, expected, "unexpected rejection for {input}");
        }
        assert_eq!(&out[..7], b"prefix\0");
        count += 1;
    }
    assert!(count > 0);
    count
}

#[test]
fn complete_committed_corpus() {
    assert_eq!(check_pairs(&corpus()), 12_544);
}

#[test]
fn independently_compiled_x86_and_x64() {
    check_pairs(include_str!("data/independent-unseen.tsv"));
}

#[test]
fn utf8_identifiers() {
    check_pairs(include_str!("data/utf8-identifiers.tsv"));
}

#[test]
fn executable_oracle_compatibility() {
    check_pairs(include_str!("data/oracle-compatibility.tsv"));
    for suffix in [b"\xff".as_slice(), b"\x01", b"\n", b"\x7f", b"\xc3\xa9"] {
        let mut input = b"?f@@YAHH@Z".to_vec();
        input.extend_from_slice(suffix);
        assert_eq!(demangle(&input).unwrap(), b"int __cdecl f(int)");
    }
}

#[test]
fn rtti_type_descriptor_names_and_rejected_suffixes() {
    check_pairs(concat!(
        ".?AVfoo@@\tclass foo `RTTI Type Descriptor Name'\n",
        ".?AUbar@@\tstruct bar `RTTI Type Descriptor Name'\n",
        ".?ATitem@@\tunion item `RTTI Type Descriptor Name'\n",
        ".?AW4Colour@@\tenum Colour `RTTI Type Descriptor Name'\n",
        ".?AH\tint `RTTI Type Descriptor Name'\n",
        ".?BVfoo@@\tclass foo const `RTTI Type Descriptor Name'\n",
    ));
    let mut state = Demangler::new();
    for input in [b".?A".as_slice(), b".?AVfoo", b".?AVfoo@@junk"] {
        let mut output = b"prefix".to_vec();
        assert!(!state.demangle(input, &mut output));
        assert_eq!(output, b"prefix");
    }
}

#[test]
fn final_output_limit_applies_to_every_success() {
    let large = "a".repeat(8000);
    let mut state = Demangler::new();
    // The qualified variable name fits, but adding its type would exceed the limit.
    let input = format!("?x@{large}@{}@3V1@@A", "1".repeat(7));
    assert!(demangle(input.as_bytes()).is_none());
    check_arbitrary(&mut state, input.as_bytes());
    let huge = "a".repeat(8190);
    for prefix in ["??_7", "??_R1A@?0A@EA@", "??_R2", "??_R3", "??_R4"] {
        let suffix = if matches!(prefix, "??_7" | "??_R4") {
            "6B@"
        } else {
            "8"
        };
        let input = format!("{prefix}{huge}@{}@{suffix}", "0".repeat(7));
        if let Some(output) = demangle(input.as_bytes()) {
            assert!(output.len() <= 65536);
        }
        check_arbitrary(&mut state, input.as_bytes());
    }
}

fn check_arbitrary(state: &mut Demangler, input: &[u8]) {
    let mut output = b"unchanged".to_vec();
    let first = demangle(input);
    let success = state.demangle(input, &mut output);
    assert_eq!(success, first.is_some());
    assert_eq!(&output[..9], b"unchanged");
    if let Some(text) = first {
        assert!(text.len() <= 65536);
        assert_eq!(&output[9..], text);
    } else {
        assert_eq!(output, b"unchanged");
    }
}

#[test]
fn mutations_truncations_and_arbitrary_bytes() {
    let corpus = corpus();
    let mut state = Demangler::default();
    let mut seed = 0x1234_5678_9abc_def0u64;
    let mut random = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for line in corpus.lines() {
        let name = line.split_once('\t').unwrap().0.as_bytes();
        for _ in 0..4 {
            let cut = random() as usize % (name.len() + 1);
            check_arbitrary(&mut state, &name[..cut]);
            let mut changed = name.to_vec();
            let index = random() as usize % changed.len();
            changed[index] = random() as u8;
            check_arbitrary(&mut state, &changed);
        }
        let mut extra = name.to_vec();
        extra.push(b'#');
        check_arbitrary(&mut state, &extra);
    }
    for _ in 0..65536 {
        let len = random() as usize % 256;
        let input: Vec<u8> = (0..len).map(|_| random() as u8).collect();
        check_arbitrary(&mut state, &input);
    }
    for size in [0, 1, 80, 256, 16384, 65536] {
        for byte in [0, b'?', b'@', b'$', b'P', 255] {
            check_arbitrary(&mut state, &vec![byte; size]);
        }
    }
    let mut deep = b"?deep@@3".to_vec();
    for _ in 0..1000 {
        deep.extend_from_slice(b"PEA");
    }
    deep.extend_from_slice(b"HEA");
    assert!(demangle(&deep).is_none());
    check_arbitrary(&mut state, &deep);
    // Every byte value occurs in a string escape; this previously caught arithmetic overflow.
    for byte in 0u8..=255 {
        let input = format!(
            "??_C@_01A@?${}{}@",
            (b'A' + byte / 16) as char,
            (b'A' + byte % 16) as char
        );
        check_arbitrary(&mut state, input.as_bytes());
    }
}

#[test]
fn independent_instances_are_concurrent_and_reusable() {
    let text = include_str!("data/independent-unseen.tsv");
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..8 {
                    check_pairs(text);
                }
            });
        }
    });
    let mut state = Demangler::new();
    for name in [b"?foo@@YAHH@Z".as_slice(), b"?", b"?foo@@YAHH@Z"] {
        check_arbitrary(&mut state, name);
    }
}

#[test]
fn scratch_state_does_not_retain_mutable_input_or_old_indices() {
    fn send_sync<T: Send + Sync>() {}
    send_sync::<Demangler>();
    let mut state = Demangler::new();
    let mut previous_outputs = Vec::new();
    for index in 0..1024 {
        let expected = format!("int __cdecl fn{index}(int)").into_bytes();
        let mut input = format!("?fn{index}@@YAHH@Z").into_bytes();
        let mut output = b"prefix:".to_vec();
        assert!(state.demangle(&input, &mut output));
        assert_eq!(&output[7..], expected);
        input.fill(255);
        drop(input);
        let saved = output.clone();
        for bad in [
            b"?".as_slice(),
            b"?partial@?$bad@",
            b"?f@@YAXPEaX@Z",
            b"\xff",
        ] {
            let before = output.clone();
            assert!(!state.demangle(bad, &mut output));
            assert_eq!(output, before);
        }
        assert_eq!(output, saved);
        assert_eq!(
            demangle(format!("?fn{index}@@YAHH@Z").as_bytes()).unwrap(),
            expected
        );
        previous_outputs.push(output);
    }
    for (index, output) in previous_outputs.iter().enumerate() {
        assert_eq!(
            &output[7..],
            format!("int __cdecl fn{index}(int)").as_bytes()
        );
    }
    // Alternate complex name/reference contexts with failed parses and the small
    // mutable inputs above, so earlier arena indices cannot affect later calls.
    for line in include_str!("data/independent-unseen.tsv").lines() {
        let (name, expected) = line.split_once('\t').unwrap();
        let mut input = name.as_bytes().to_vec();
        let mut out = Vec::new();
        assert!(state.demangle(&input, &mut out));
        input.clear();
        assert_eq!(out, expected.as_bytes());
        assert!(!state.demangle(b"?incomplete@?$template@", &mut out));
        assert_eq!(out, expected.as_bytes());
    }
}
