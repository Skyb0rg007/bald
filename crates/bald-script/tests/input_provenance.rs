#![cfg(unix)]
use bald_script::parse_linking_bytes_for;
use std::path::Path;

#[test]
fn nested_include_inputs_keep_their_innermost_source_and_native_bytes() {
    let load = |path: &Path| {
        Ok(match path.to_str().unwrap() {
            "sub/outer.ld" => b"INPUT(outer.o) INCLUDE inner/body.ld INPUT(after.o)".to_vec(),
            "inner/body.ld" => b"GROUP(\"a-\xff.o\" AS_NEEDED(b.o))".to_vec(),
            _ => panic!("unexpected include: {}", path.display()),
        })
    };
    for lld in [false, true] {
        let script = parse_linking_bytes_for(
            b"INPUT(first.o) INCLUDE sub/outer.ld INPUT(last.o)",
            Some(&load),
            false,
            lld,
        )
        .unwrap();
        let sources: Vec<_> = script
            .inputs
            .iter()
            .map(|entry| entry.include.as_deref())
            .collect();
        assert_eq!(
            sources,
            [
                None,
                Some(Path::new("sub/outer.ld")),
                Some(Path::new("inner/body.ld")),
                Some(Path::new("inner/body.ld")),
                Some(Path::new("sub/outer.ld")),
                None
            ]
        );
        assert_eq!(
            script.inputs[2].path.as_os_str().as_encoded_bytes(),
            b"a-\xff.o"
        );
        assert_eq!(script.inputs[2].group, script.inputs[3].group);
        assert!(script.inputs[3].as_needed);
    }
}
