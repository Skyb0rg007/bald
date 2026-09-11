#![no_main]
use bald_version_script::{DynamicList, ExportVersion, Pattern, VersionScript};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    let pattern = Pattern::parse(text);
    for name in [
        b"".as_slice(),
        b"api",
        b"api_v2",
        b"internal",
        data,
    ] {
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
        for name in script.exact_global_names() {
            assert!(matches!(script.classify(name), Some(ExportVersion::Node(_))));
        }
    }
});
