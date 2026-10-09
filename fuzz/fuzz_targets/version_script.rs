#![no_main]
use bald_symbol_pattern::Pattern;
use bald_version_script::{DynamicList, ExportVersion, VersionScript};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // `extern "C++"` patterns match these names demangled.
    let _ = bald_itanium_demangle::demangle(data);
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    let pattern = Pattern::parse(text);
    for name in [b"".as_slice(), b"api", b"api_v2", b"internal", data] {
        let _ = pattern.matches(name);
    }

    let _ = DynamicList::parse_file(text);
    if let Ok(script) = VersionScript::parse(text) {
        let node_count = script.nodes.len();
        for name in [
            b"".as_slice(),
            b"api",
            b"api_v2",
            b"internal",
            b"_Znwm",
            b"_ZTI3Foo",
            data,
        ] {
            if let Some(ExportVersion::Node(index)) = script.classify(name) {
                assert!(index < node_count);
            }
        }
        for (name, _, _) in script.exact_globals() {
            assert!(matches!(
                script.classify(name),
                Some(ExportVersion::Node(_))
            ));
        }
    }
});
