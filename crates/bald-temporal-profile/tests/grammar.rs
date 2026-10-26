use bald_temporal_profile::read;

fn profile(numbers: [&[u8]; 3], trace: &[u8], names: &[&[u8]]) -> Vec<u8> {
    let mut bytes = b":ir\n:temporal_prof_traces\n".to_vec();
    for number in numbers {
        bytes.extend_from_slice(number);
        bytes.push(b'\n');
    }
    bytes.extend_from_slice(trace);
    bytes.push(b'\n');
    for name in names {
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(b"\n0\n1\n1\n");
    }
    bytes
}

#[test]
fn temporal_numbers_follow_llvm_radix_and_padding_rules() {
    for field in 0..3 {
        for number in [
            b"1".as_slice(),
            b"0x1",
            b"0X1",
            b"0b1",
            b"0B1",
            b"01",
            b"1\r",
        ] {
            let mut numbers = [b"1".as_slice(); 3];
            numbers[field] = number;
            assert_eq!(
                read(&profile(numbers, b"foo", &[b"foo"])).unwrap(),
                vec![vec![b"foo".to_vec()]]
            );
        }
        for number in [
            b"+1".as_slice(),
            b"-1",
            b" 1",
            b"1 ",
            b"1\t",
            b"08",
            b"0x",
            b"0b",
            b"18446744073709551616",
        ] {
            let mut numbers = [b"1".as_slice(); 3];
            numbers[field] = number;
            assert!(
                read(&profile(numbers, b"foo", &[b"foo"])).is_err(),
                "{field} {number:?}"
            );
        }
    }
    let mut bytes = b":temporal_prof_traces\n010\n010\n".to_vec();
    for _ in 0..8 {
        bytes.extend_from_slice(b"1\nfoo\n");
    }
    bytes.extend_from_slice(b"foo\n0\n1\n1\n");
    assert_eq!(read(&bytes).unwrap().len(), 8);
}

#[test]
fn repeated_blocks_accumulate_and_validate_later_records() {
    let mut bytes = b":ir\n:temporal_prof_traces\n0\n0\n:temporal_prof_traces\n1\n1\n1\nfoo\n:temporal_prof_traces\n1\n2\n1\nbar\n".to_vec();
    let end = bytes.len();
    bytes.extend_from_slice(b"foo\n0\n1\n1\nbar\n0\n1\n1\n");
    assert_eq!(
        read(&bytes).unwrap(),
        vec![vec![b"foo".to_vec()], vec![b"bar".to_vec()]]
    );
    assert!(read(&bytes[..end - 4]).is_err());
}

#[test]
fn absent_counter_names_are_filtered_without_reordering_byte_names() {
    let trace = b"foo,\xffbar,foo,cold";
    for names in [
        vec![],
        vec![b"foo".as_slice()],
        vec![b"\xffbar".as_slice()],
        vec![b"foo".as_slice(), b"\xffbar", b"cold"],
    ] {
        let expected: Vec<_> = trace
            .split(|&b| b == b',')
            .filter(|n| names.contains(n))
            .map(<[u8]>::to_vec)
            .collect();
        assert_eq!(
            read(&profile([b"1"; 3], trace, &names)).unwrap(),
            vec![expected]
        );
    }
}

#[test]
fn optional_records_do_not_create_counter_names() {
    let mut bytes = profile([b"1"; 3], b"foo,target,bar,7", &[b"foo"]);
    bytes.extend_from_slice(b"$2\n0x1\n0xff\n1\n0\n1\n1\ntarget:7\nbar\n0\n1\n1\n");
    assert_eq!(
        read(&bytes).unwrap(),
        vec![vec![b"foo".to_vec(), b"target".to_vec(), b"bar".to_vec()]]
    );
}

#[test]
fn short_trace_search_does_not_confuse_records_or_substrings_with_names() {
    // Decimal counters can have leading zeroes even though temporal fields use
    // octal detection. Neither counters nor value records are function names.
    let mut bytes = profile([b"1"; 3], b"08,foo:7,bar,foo", &[b"foobar"]);
    bytes.extend_from_slice(b"1\n0\n1\n1\nfoo:7\nother\n0\n1\n08\n");
    assert_eq!(read(&bytes).unwrap(), vec![vec![b"foo".to_vec()]]);
    assert_eq!(
        read(&profile([b"1"; 3], b"foo,bar", &[b"foobar"])).unwrap(),
        vec![Vec::<Vec<u8>>::new()]
    );
}

#[test]
fn bounded_tail_probe_preserves_record_boundaries_and_missing_names() {
    let mut bytes = profile([b"1"; 3], b"early,late,missing", &[b"early"]);
    for i in 0..200 {
        bytes.extend_from_slice(format!("unrelated_{i}\n0\n1\n1\n").as_bytes());
    }
    bytes.extend_from_slice(b"late\n0\n1\n1\n");
    assert_eq!(
        read(&bytes).unwrap(),
        vec![vec![b"early".to_vec(), b"late".to_vec()]]
    );
    // The endpoint must not turn a substring or a value-site name into the
    // exact function-name record being requested.
    let mut bytes = profile([b"1"; 3], b"early,late:7,late", &[b"early"]);
    for i in 0..200 {
        bytes.extend_from_slice(format!("unrelated_{i}\n0\n1\n1\n").as_bytes());
    }
    bytes.extend_from_slice(b"later\n0\n1\n1\n1\n0\n1\n1\nlate:7\n");
    assert_eq!(
        read(&bytes).unwrap(),
        vec![vec![b"early".to_vec(), b"late".to_vec()]]
    );
}

#[test]
fn tail_window_start_inside_a_name_is_not_a_record_boundary() {
    let mut bytes = profile([b"1"; 3], b"late", &[b"first"]);
    bytes.extend_from_slice(b"prefixlate\n0\n1\n1\n");
    bytes.extend(std::iter::repeat_n(b'x', 238));
    bytes.extend_from_slice(b"\n0\n1\n1\n");
    let start = bytes.len() - 256;
    assert_eq!(&bytes[start..start + 4], b"late");
    assert_eq!(bytes[start - 1], b'x');
    assert_eq!(read(&bytes).unwrap(), vec![Vec::<Vec<u8>>::new()]);
}
