use bald_args_state::{CommonState, OptimizationState};

#[test]
fn profile_records_preserve_bytes_and_match_llvm_count_grammar() {
    let path = std::env::temp_dir().join(format!("bald-callgraph-{}.txt", std::process::id()));
    let parse = |bytes: &[u8]| {
        std::fs::write(&path, bytes).unwrap();
        let mut common = CommonState::default();
        let mut optimization = OptimizationState::default();
        let result = bald_args_parse_c::optimization::call_graph_file(
            path.to_str().unwrap(),
            &mut common,
            &mut optimization,
        );
        result.map(|()| optimization.call_graph_order)
    };
    for (count, expected) in [
        ("0", 0),
        ("010", 8),
        ("10", 10),
        ("0x10", 16),
        ("0XFF", 255),
        ("0b10", 2),
        ("0B10", 2),
        ("0o10", 8),
        ("18446744073709551615", u64::MAX),
        ("0xffffffffffffffff", u64::MAX),
    ] {
        let edges = parse(format!("a b {count}\n").as_bytes()).unwrap();
        assert_eq!(edges[0].weight, expected, "{count}");
    }
    for record in [
        "a b +1",
        "a b -1",
        "a b 08",
        "a b 18446744073709551616",
        "a b 0x",
        "a b 0b2",
        "a b 0o8",
        "a b 0O10",
        "a b 1 extra",
        "a b 1 #comment",
        "a\tb\t1",
        "a  b 1",
        "a b 1\u{a0}",
        "a b",
        "a b ",
    ] {
        assert!(parse(record.as_bytes()).is_err(), "{record:?}");
    }
    for space in [
        "\u{a0}", "\u{2003}", "\u{3000}", "\u{85}", "\t", "\u{b}", "\u{c}",
    ] {
        for (from, to) in [
            (format!("a{space}"), "b".into()),
            ("a".into(), format!("{space}b")),
        ] {
            let edges = parse(format!("{from} {to} 1\n").as_bytes()).unwrap();
            assert_eq!(edges[0].caller.as_bytes(), from.as_bytes());
            assert_eq!(edges[0].callee.as_bytes(), to.as_bytes());
        }
    }
    let edges = parse(b" \t# comment\r\n\n \ta\xff b\xfe 010\t\r\n").unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].caller.as_bytes(), b"a\xff");
    assert_eq!(edges[0].callee.as_bytes(), b"b\xfe");
    assert_eq!(edges[0].weight, 8);
    std::fs::remove_file(path).unwrap();
}
