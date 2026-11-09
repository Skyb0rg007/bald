use bald_wasm_binary::binary::{name, section, uint};
use bald_wasm_parse::parse;

const HEADER: &[u8] = b"\0asm\x01\0\0\0";

/// An object holding an empty `linking` section and a `target_features`
/// section listing `features` as `(prefix, name)`.
fn object_with_features(features: &[(u8, &str)]) -> Vec<u8> {
    let mut bytes = HEADER.to_vec();
    let mut linking = Vec::new();
    name(&mut linking, "linking");
    uint(&mut linking, 2);
    section(&mut bytes, 0, &linking);
    let mut body = Vec::new();
    name(&mut body, "target_features");
    uint(&mut body, features.len() as u32);
    for &(prefix, feature) in features {
        body.push(prefix);
        name(&mut body, feature);
    }
    section(&mut bytes, 0, &body);
    bytes
}

/// Severity: accepts-invalid (wrong decision).
///
/// Reference rule: LLVM's wasm object reader, which wasm-ld 23 (LLD 23.1.1)
/// uses for every input, rejects a `target_features` section that names a
/// feature twice, whatever the prefixes:
/// `target features section contains repeated feature "sign-ext"`.
///
/// Repro: an llvm-mc object whose `.custom_section.target_features` lists
/// `+sign-ext` twice (or `+sign-ext` and `-sign-ext`, linked with
/// `--no-check-features`); wasm-ld fails, bald links it.
///
/// Offending code: `crates/bald-wasm-parse/src/parse.rs` (`parse`, the
/// `"target_features"` arm), which checks the prefix but not repeats. The
/// `producers` arm next to it does reject repeats.
#[test]
fn target_features_section_rejects_repeated_feature() {
    for features in [[(b'+', "sign-ext"), (b'+', "sign-ext")], [(b'+', "sign-ext"), (b'-', "sign-ext")]] {
        let bytes = object_with_features(&features);
        let error = parse::parse("repeated.o".into(), &bytes).err().map(|error| format!("{error:#}"));
        assert!(error.as_deref().is_some_and(|error| error.contains("repeated feature")), "{features:?}: {error:?}");
    }
    let bytes = object_with_features(&[(b'+', "sign-ext"), (b'-', "atomics")]);
    assert!(parse::parse("distinct.o".into(), &bytes).is_ok());
}
