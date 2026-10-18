use bald_symbol_pattern::Pattern;
use bald_symbol_pattern::set::StarSet;

fn oracle(patterns: &[Pattern], name: &[u8]) -> bool {
    patterns
        .iter()
        .any(|p| !matches!(p, Pattern::Any | Pattern::Exact(_)) && p.matches(name))
}

#[test]
fn shared_literals_preserve_overlaps_anchors_order_and_fallbacks() {
    let mut text = vec![
        "*abc*def*",
        "*abcdef*",
        "*bcd*",
        "abc*xyz",
        "*abc*bc*",
        "*abc*abc*",
        "left*middle*right",
        "*middle*",
        "*éclair*",
        "*uvwx*",
        "*QRST*",
        "*mnop*",
        "*opqr*",
        "prefix*",
        "*suffix",
        "*a?z",
        "*",
        "literal",
    ];
    let patterns: Vec<_> = text.iter().map(|s| Pattern::parse(s)).collect();
    let set = StarSet::new(&patterns);
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx2") {
        assert!(
            set.is_some(),
            "the test's literal set should use packed search"
        );
    }
    let Some(set) = set else { return };
    for name in [
        "",
        "abcdef",
        "defabc",
        "abcdexyz",
        "abcabc",
        "abc",
        "prefix",
        "leftmiddleright",
        "rightmiddleleft",
        "éclair",
        "abczzabc",
        "fooaaz",
        "suffix",
    ] {
        assert_eq!(
            set.matches(name.as_bytes()),
            oracle(&patterns, name.as_bytes()),
            "{name}"
        );
    }
    for first in 0..=255u8 {
        for last in 0..=255u8 {
            let name = [first, b'a', b'b', b'c', b'd', b'e', b'f', last];
            assert_eq!(set.matches(&name), oracle(&patterns, &name), "{name:?}");
        }
    }
    // Too few patterns and over-budget literals retain the ordinary matcher.
    text.truncate(7);
    assert!(StarSet::new(&text.iter().map(|s| Pattern::parse(s)).collect::<Vec<_>>()).is_none());
    let huge: Vec<_> = (0..8)
        .map(|i| Pattern::parse(&format!("*{}-{i}*", "a".repeat(200))))
        .collect();
    assert!(StarSet::new(&huge).is_none());
}

#[test]
fn large_sets_and_unsupported_shapes_keep_a_safe_fallback() {
    let mut patterns: Vec<_> = (0..64)
        .map(|i| Pattern::parse(&format!("*anchor_{i:02}*")))
        .collect();
    if let Some(set) = StarSet::new(&patterns) {
        assert!(set.matches(b"anchor_63"));
        assert!(!set.matches(b"anchor_64"));
    }
    patterns.push(Pattern::parse("*anchor_64*"));
    assert!(StarSet::new(&patterns).is_none());
}
