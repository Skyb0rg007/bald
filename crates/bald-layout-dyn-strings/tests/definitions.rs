use bald_elf_types::VERSYM_HIDDEN;
use bald_input_types::GlobalId;
use bald_layout_dyn_strings::versions::build_definitions;
use bald_version_script::VersionScript;
use rustc_hash::FxHashMap;

#[test]
fn repeated_undeclared_names_keep_first_global_order_and_script_indices() {
    for count in [0, 1, 8, 257, 1024] {
        let script = VersionScript::parse_with("KNOWN {};", false).unwrap();
        let mut explicit = FxHashMap::default();
        let mut expected = vec![b"KNOWN".to_vec()];
        for i in 0..count {
            let name = if i % 7 == 0 {
                b"KNOWN".to_vec()
            } else {
                format!("COMMON_PREFIX_{:03}", (i * 73) % 257).into_bytes()
            };
            if !expected.contains(&name) {
                expected.push(name.clone());
            }
            explicit.insert(GlobalId::from_usize_unchecked(i), (name, i % 2 == 0));
        }
        let mut dynstr = vec![0];
        let defs = build_definitions(&mut dynstr, Some(&script), "test.so", Vec::new(), &explicit, true).unwrap();
        assert_eq!(defs.records.len(), expected.len() + 1);
        for (record, name) in defs.records[1..].iter().zip(&expected) {
            let at = record.name_off.index();
            assert_eq!(&dynstr[at..at + name.len()], name);
            assert_eq!(dynstr[at + name.len()], 0);
        }
        for (global, (name, default)) in &explicit {
            let index = expected.iter().position(|n| n == name).unwrap() as u16 + 2;
            assert_eq!(defs.explicit_versions[global], index | if *default { 0 } else { VERSYM_HIDDEN });
        }
    }
}

#[test]
fn undeclared_versions_still_reject_exhausting_the_index_namespace() {
    let explicit =
        (0..32767).map(|i| (GlobalId::from_usize_unchecked(i), (format!("V{i}").into_bytes(), true))).collect();
    let mut dynstr = vec![0];
    let error = build_definitions(&mut dynstr, None, "test.so", Vec::new(), &explicit, true)
        .err()
        .expect("the base and versions exceed the 15-bit namespace");
    assert!(error.to_string().contains("15-bit namespace"));
    assert_eq!(dynstr, [0]);
}

#[test]
fn byte_version_names_parents_hashes_and_explicit_bindings_survive_emission() {
    for lld in [false, true] {
        let text = if lld {
            b"\"VER_\xff\" {}; \"CHILD_\xc3\" {} \"VER_\xff\";".as_slice()
        } else {
            b"VER_ {}; CHILD_ {} VER_;"
        };
        let first = if lld { b"\"VER_\xff\"".as_slice() } else { b"VER_" };
        let second = if lld { b"\"CHILD_\xc3\"".as_slice() } else { b"CHILD_" };
        let script = VersionScript::parse_bytes_with(text, lld).unwrap();
        let mut explicit = FxHashMap::default();
        explicit.insert(GlobalId::from_usize_unchecked(0), (first.to_vec(), false));
        let mut strings = vec![0];
        let definitions =
            build_definitions(&mut strings, Some(&script), "test.so", Vec::new(), &explicit, false).unwrap();
        assert_eq!(definitions.explicit_versions[&GlobalId::from_usize_unchecked(0)], 2 | VERSYM_HIDDEN);
        for (record, expected) in definitions.records[1..].iter().zip([first, second]) {
            let offset = record.name_off.index();
            assert_eq!(&strings[offset..offset + expected.len()], expected);
        }
        assert_eq!(definitions.records[2].parent_name_offsets.len(), usize::from(!lld));
    }
}

#[test]
fn empty_gnu_nodes_are_weak_only_without_patterns_or_explicit_uses() {
    for lld in [false, true] {
        for (text, empty) in [
            ("V {};", true),
            ("V { global: api; };", false),
            ("V { local: *; };", false),
            (r#"V { global: extern "C++" { "api()"; }; };"#, false),
            (r#"V { local: extern "C++" { "api()"; }; };"#, false),
        ] {
            let script = VersionScript::parse_with(text, lld).unwrap();
            let definitions =
                build_definitions(&mut vec![0], Some(&script), "test.so", Vec::new(), &FxHashMap::default(), false)
                    .unwrap();
            assert_eq!(definitions.records[1].flags, if !lld && empty { 2 } else { 0 });
        }
        let script = VersionScript::parse_with("V {};", lld).unwrap();
        let explicit = [(GlobalId::from_usize_unchecked(0), (b"V".to_vec(), true))].into_iter().collect();
        let definitions =
            build_definitions(&mut vec![0], Some(&script), "test.so", Vec::new(), &explicit, false).unwrap();
        assert!(definitions.exports.is_empty());
        assert_eq!(definitions.records[1].flags, 0, "a hidden use still keeps the node non-weak");
    }
    let script = VersionScript::parse_with("EMPTY {};", false).unwrap().with_default_version("test.so");
    let definitions =
        build_definitions(&mut vec![0], Some(&script), "test.so", Vec::new(), &FxHashMap::default(), false).unwrap();
    assert_eq!(definitions.records[1].flags, 0, "the default-symver node is not a weak placeholder");
    assert_eq!(definitions.records[2].flags, 2);
}

#[test]
fn empty_node_weakness_counts_explicit_definitions_and_preserves_lld_policy() {
    for lld in [false, true] {
        let script = VersionScript::parse_with("EMPTY {}; LOCAL { local: *; }; USED {};", lld).unwrap();
        let mut defs =
            build_definitions(&mut vec![0], Some(&script), "lib.so", Vec::new(), &FxHashMap::default(), false).unwrap();
        bald_layout_dyn_strings::versions::mark_empty_definitions(&mut defs, &script, [b"hidden@@USED".as_slice()]);
        assert_eq!(
            defs.records.iter().map(|record| record.flags).collect::<Vec<_>>(),
            [1, if lld { 0 } else { 2 }, 0, 0]
        );
    }
}

#[test]
fn patterned_nodes_never_scan_definition_names_for_weakness() {
    let script = VersionScript::parse_with("V { global: *; };", false).unwrap();
    let mut defs =
        build_definitions(&mut vec![0], Some(&script), "lib.so", Vec::new(), &FxHashMap::default(), false).unwrap();
    let names = std::iter::from_fn(|| -> Option<&[u8]> { panic!("unnecessary definition scan") });
    bald_layout_dyn_strings::versions::mark_empty_definitions(&mut defs, &script, names);
    assert_eq!(defs.records[1].flags, 0);
}

#[test]
fn synthesized_default_version_is_not_a_weak_empty_script_node() {
    let script = VersionScript::default().with_default_version("lib.so");
    let mut defs =
        build_definitions(&mut vec![0], Some(&script), "lib.so", Vec::new(), &FxHashMap::default(), false).unwrap();
    bald_layout_dyn_strings::versions::mark_empty_definitions(&mut defs, &script, std::iter::empty());
    assert_eq!(defs.records[1].flags, 0);
}
