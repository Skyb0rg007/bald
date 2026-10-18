use super::*;

#[test]
fn small_links_do_not_construct_a_shared_searcher() {
    let patterns = (0..8).map(|i| format!("*anchor_{i}*;")).collect::<String>();
    let script =
        crate::VersionScript::parse(&format!("{{ global: {patterns} local: *; }};")).unwrap();
    let expected = script.classify(b"anchor_7");
    assert!(expected.is_some());
    let classify = |count| script.classify_global(&vec![(); count], 0, b"anchor_7", false);
    for count in [8, 4095] {
        assert_eq!(classify(count), expected);
        assert!(script.nodes[0].filters[0].star_set.get().is_none());
    }
    assert_eq!(classify(4096), expected);
    assert!(script.nodes[0].filters[0].star_set.get().is_some());
}

#[test]
fn filter_preserves_matches_for_every_two_byte_prefix() {
    for patterns in [
        vec!["Py*", "_Py*", "__Z*", "_init", "*"],
        vec!["x*", "ab*", "xy*"],
        vec!["a?", "[[:alpha:]]*", "*tail"],
        vec!["begin*middle*end", "literal", "*"],
        vec!["é*", "a\\*b"],
        vec![
            "*abc*", "*bcd*", "*cde*", "*def*", "*ghi*", "*ijk*", "*klm*", "*xyz*", "literal", "*",
        ],
        vec![""],
        vec![],
    ] {
        let patterns: Vec<_> = patterns.into_iter().map(Pattern::parse).collect();
        let filter = Wildcards::new(&patterns);
        let check = |name: &[u8]| {
            let specific = patterns.iter().any(|pattern| {
                !matches!(pattern, Pattern::Any | Pattern::Exact(_)) && pattern.matches(name)
            });
            let star = patterns.iter().any(|p| matches!(p, Pattern::Any));
            let actual = filter.matches(&patterns, name, true);
            assert_eq!(actual, (specific, star), "{name:?}");
        };
        check(b"");
        for first in 0..=255u8 {
            check(&[first]);
            for second in 0..=255u8 {
                check(&[first, second]);
                check(&[first, second, b'm', b'i', b'd', b't', b'a', b'i', b'l']);
            }
        }
        for name in "éclair|begin middle end|xy|Py_Initialize|abcdef|literal|a xyz b".split('|') {
            check(name.as_bytes());
        }
    }
}
