use bald_script_pattern_order::{first_matches_all, specs};

#[test]
fn cached_prefixes_match_byte_slice_semantics_at_every_short_boundary() {
    for prefix_length in 0..=10 {
        let prefix = "a".repeat(prefix_length);
        let parsed = bald_script_parse::parse(&format!("SECTIONS {{ .out : {{ *({prefix}*) }} }}"))
            .unwrap()
            .sections
            .unwrap();
        let inputs = specs(&parsed);
        let spec = inputs[0].unwrap();
        for length in 0..=12 {
            for changed in 0..=length {
                let mut name = vec![b'a'; length];
                if changed < length {
                    name[changed] = 0xff;
                }
                assert_eq!(
                    first_matches_all(spec, [name.as_slice()].into_iter()),
                    name.starts_with(prefix.as_bytes()),
                    "prefix={prefix_length} length={length} changed={changed}"
                );
            }
        }
        let names = [prefix.as_bytes(), b"aaaaaaaaaaaaaaaa", b"different"];
        assert_eq!(
            first_matches_all(spec, names.into_iter()),
            names.iter().all(|name| name.starts_with(prefix.as_bytes()))
        );
    }
}
