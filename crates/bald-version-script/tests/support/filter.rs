use super::*;

#[test]
fn filter_preserves_matches_for_every_two_byte_prefix() {
    for patterns in [
        vec!["Py*", "_Py*", "__Z*", "_init", "*"],
        vec!["x*", "ab*", "xy*"],
        vec!["a?", "[[:alpha:]]*", "*tail"],
        vec!["begin*middle*end", "literal", "*"],
        vec!["é*", "a\\*b"],
        vec![""],
        vec![],
    ] {
        let patterns: Vec<_> = patterns.into_iter().map(Pattern::parse).collect();
        let filter = Wildcards::new(&patterns);
        let check = |name: &[u8]| {
            let specific = patterns.iter().any(|pattern| {
                !matches!(pattern, Pattern::Any | Pattern::Exact(_)) && pattern.matches(name)
            });
            let star = patterns
                .iter()
                .any(|pattern| matches!(pattern, Pattern::Any));
            assert_eq!(
                filter.matches(&patterns, name),
                (specific, star),
                "{name:?}"
            );
        };
        check(b"");
        for first in 0..=255u8 {
            check(&[first]);
            for second in 0..=255u8 {
                check(&[first, second]);
                check(&[first, second, b'm', b'i', b'd', b't', b'a', b'i', b'l']);
            }
        }
        for name in ["éclair", "begin middle end", "xy", "Py_Initialize"] {
            check(name.as_bytes());
        }
    }
}
