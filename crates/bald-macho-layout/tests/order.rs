mod wire_reference;
use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_macho_core::{Arch, HeaderOptions, OutSec, OutputMode};
use bald_macho_layout::{ImageLayout, LayoutOptions, LayoutRequest, layout_reusing};
use bald_macho_section_renames::Routing;
use bald_macho_types::{
    S_ATTR_PURE_INSTRUCTIONS, S_THREAD_LOCAL_REGULAR, S_THREAD_LOCAL_ZEROFILL, S_ZEROFILL,
};
use bald_relink_reuse::{Key, Session};
use std::{path::Path, sync::Arc};
fn session(path: &Path) -> Arc<Session> {
    let storage = LinkStorage::new();
    let cache = open_for_output(
        &storage,
        &CacheMode::Path(path.to_owned()),
        &path.with_extension("out"),
        1,
        1,
        0,
        true,
    )
    .unwrap();
    Session::open_proven(
        CacheHandles::new(Some(&cache)).commit().read(),
        "macho-order-test",
    )
    .unwrap()
}
fn section(name: &str, flags: u32, text: bool) -> OutSec {
    OutSec {
        segname: if text { "__TEXT" } else { "__DATA" }.into(),
        sectname: name.into(),
        flags,
        align_pow2: 3,
        size: 8,
        addr: 0,
        offset: 0,
        zerofill: matches!(flags, S_THREAD_LOCAL_ZEROFILL | S_ZEROFILL),
        reserved1: 0,
        reserved2: 0,
        parts: Vec::new(),
    }
}
// Production routes input names before merging them into output sections.
// Layout receives these names and must not apply a second rename.
fn routed_inputs(mut sections: Vec<OutSec>, header: &HeaderOptions) -> Vec<OutSec> {
    let routing = Routing::new(header).unwrap();
    for section in &mut sections {
        let (segment, name) = routing.input(&section.segname, &section.sectname);
        let names = (segment.to_owned(), name.to_owned());
        section.segname = names.0;
        section.sectname = names.1;
    }
    sections
}
fn run(
    mut sections: Vec<OutSec>,
    header: &HeaderOptions,
    arch: Arch,
    mode: OutputMode,
    reuse: Option<&Session>,
) -> (ImageLayout, Vec<OutSec>) {
    let plan = layout_reusing(
        LayoutRequest {
            output: Path::new("out"),
            options: LayoutOptions {
                sectalign: &[],
                install_name: None,
                chained_fixups: false,
                init_routine: false,
                rpaths: &[],
                headerpad: None,
                headerpad_max: false,
                segprot: &[],
                header,
                segments: &[],
                bounded: &[],
                platform_version: (1, 0x000b_0000, 0),
            },
            objects: &[],
            dylibs: &[],
            out_secs: &mut sections,
            arch,
            page: arch.page(),
            mode,
        },
        reuse,
    )
    .unwrap();
    (plan, sections)
}
fn snapshot(result: &(ImageLayout, Vec<OutSec>)) -> Vec<u8> {
    let (p, sections) = result;
    serde_json::to_vec(&serde_json::json!([
        p.text_out.iter().map(|id| id.index()).collect::<Vec<_>>(),
        p.data_out.iter().map(|id| id.index()).collect::<Vec<_>>(),
        [
            p.install_name,
            p.sizeofcmds,
            p.arm64e,
            p.chained,
            p.text_vmsize,
            p.text_filesize,
            p.data_vmaddr,
            p.data_vmsize,
            p.data_fileoff,
            p.linkedit_fileoff
        ],
        p.data_segs
            .iter()
            .map(|s| serde_json::json!([
                s.name,
                s.vmaddr,
                s.vmsize,
                s.fileoff,
                s.filesize,
                s.maxprot,
                s.initprot,
                s.flags,
                s.members.iter().map(|id| id.index()).collect::<Vec<_>>()
            ]))
            .collect::<Vec<_>>(),
        sections
            .iter()
            .map(|s| serde_json::json!([
                s.segname,
                s.sectname,
                s.flags,
                s.align_pow2,
                s.size,
                s.addr,
                s.offset,
                s.zerofill,
                s.reserved1,
                s.reserved2
            ]))
            .collect::<Vec<_>>()
    ]))
    .unwrap()
}
#[test]
fn section_order_keeps_equal_keys_tls_groups_and_incremental_selectors() {
    let temp = tempfile::tempdir().unwrap();
    let sections = vec![
        section("__z", S_ATTR_PURE_INSTRUCTIONS, true),
        section("__a", S_ATTR_PURE_INSTRUCTIONS, true),
        section("__x", 0, true),
        section("__a", S_ATTR_PURE_INSTRUCTIONS, true),
        section("__data", 0, false),
        section("__objc_selrefs", 0, false),
        section("__data", 0, false),
        section("__thread_data", S_THREAD_LOCAL_REGULAR, false),
        section("__thread_bss", S_THREAD_LOCAL_ZEROFILL, false),
        section("__aaa", 0, false),
        section("__bss", S_ZEROFILL, false),
        section("__datb", 0, false),
    ];
    for incremental in [false, true] {
        for (arm, arch) in [(false, Arch::X86_64), (true, Arch::Arm64)] {
            for (dylib, mode) in [
                (false, OutputMode::StaticExecutable),
                (true, OutputMode::Dylib),
            ] {
                let header = HeaderOptions {
                    incremental,
                    ..HeaderOptions::default()
                };
                let expected = run(sections.clone(), &header, arch, mode, None);
                assert_eq!(
                    expected
                        .0
                        .text_out
                        .iter()
                        .map(|id| id.index())
                        .collect::<Vec<_>>(),
                    [1, 3, 0, 2]
                );
                let data = if incremental {
                    [9, 4, 6, 5, 11, 7, 8, 10]
                } else {
                    [9, 4, 6, 11, 5, 7, 8, 10]
                };
                assert_eq!(
                    expected
                        .0
                        .data_out
                        .iter()
                        .map(|id| id.index())
                        .collect::<Vec<_>>(),
                    data
                );
                let path = temp.path().join(format!("{incremental}-{arm}-{dylib}"));
                let cold = session(&path);
                assert_eq!(
                    snapshot(&run(sections.clone(), &header, arch, mode, Some(&cold))),
                    snapshot(&expected)
                );
                cold.save();
                let warm = session(&path);
                assert!(warm.warm);
                assert_eq!(
                    snapshot(&run(sections.clone(), &header, arch, mode, Some(&warm))),
                    snapshot(&expected)
                );
            }
        }
    }
}
#[test]
fn utf8_names_keep_lexicographic_and_stable_tie_order() {
    let sections = vec![
        section("__aé", S_ATTR_PURE_INSTRUCTIONS, true),
        section("__az", S_ATTR_PURE_INSTRUCTIONS, true),
        section("__aé", S_ATTR_PURE_INSTRUCTIONS, true),
    ];
    let result = run(
        sections,
        &HeaderOptions::default(),
        Arch::Arm64,
        OutputMode::StaticExecutable,
        None,
    );
    assert_eq!(
        result
            .0
            .text_out
            .iter()
            .map(|id| id.index())
            .collect::<Vec<_>>(),
        [1, 0, 2]
    );
}

fn legacy_key(sections: &[OutSec], header: &HeaderOptions) -> [u8; 16] {
    let options = LayoutOptions {
        sectalign: &[],
        install_name: None,
        chained_fixups: false,
        init_routine: false,
        rpaths: &[],
        headerpad: None,
        headerpad_max: false,
        segprot: &[],
        header,
        segments: &[],
        bounded: &[],
        platform_version: (1, 0x000b_0000, 0),
    };
    let mut key = Key::default();
    key.bytes(b"macho-layout-v3");
    key.bytes(format!("{options:?}").as_bytes());
    key.bytes(b"out");
    for word in [
        Arch::Arm64.cputype() as u64,
        Arch::Arm64.page(),
        OutputMode::StaticExecutable as u64,
        0,
        0,
        sections.len() as u64,
    ] {
        key.word(word);
    }
    for section in sections {
        key.bytes(&wire_reference::section(section));
    }
    key.finish()
}
#[test]
fn borrowed_serialization_preserves_original_keys_bytes_and_replay() {
    let temp = tempfile::tempdir().unwrap();
    let mut sections = vec![
        section("__aé", S_ATTR_PURE_INSTRUCTIONS, true),
        section("__quote\"", S_ATTR_PURE_INSTRUCTIONS, true),
        section("__slash\\", S_ATTR_PURE_INSTRUCTIONS, true),
        section("__line\n", S_ATTR_PURE_INSTRUCTIONS, true),
        section("__data", 0, false),
    ];
    for (i, section) in sections.iter_mut().enumerate() {
        section.reserved1 = i as u32;
        section.reserved2 = 13 + i as u32;
    }
    for incremental in [false, true] {
        let header = HeaderOptions {
            incremental,
            ..HeaderOptions::default()
        };
        let key = legacy_key(&sections, &header);
        let cold = session(&temp.path().join(format!("new-{incremental}")));
        let mut expected = run(
            sections.clone(),
            &header,
            Arch::Arm64,
            OutputMode::StaticExecutable,
            Some(&cold),
        );
        let original_bytes = wire_reference::plan(&expected.0, &expected.1);
        assert_eq!(cold.recorded(key).unwrap().as_ref(), original_bytes);
        // A distinctive parent result proves actual replay through the old key.
        let mut stored: serde_json::Value = serde_json::from_slice(&original_bytes).unwrap();
        stored["text_vm"] = serde_json::json!(0x12345u64);
        let bytes = serde_json::to_vec(&stored).unwrap();
        let path = temp.path().join(format!("legacy-{incremental}"));
        let seed = session(&path);
        seed.record(key, &bytes);
        seed.save();
        let warm = session(&path);
        assert!(warm.warm);
        expected.0.text_vmsize = 0x12345;
        assert_eq!(
            snapshot(&run(
                sections.clone(),
                &header,
                Arch::Arm64,
                OutputMode::StaticExecutable,
                Some(&warm)
            )),
            snapshot(&expected)
        );
    }
}

#[test]
fn section_then_segment_rename_accepts_an_absent_source() {
    for arch in [Arch::Arm64, Arch::X86_64] {
        for reverse in [false, true] {
            let mut header = HeaderOptions::default();
            header.section_renames.push([
                "__DATA".into(),
                "__original".into(),
                "__CUSTOM".into(),
                "__final".into(),
            ]);
            header
                .segment_renames
                .push(("__DATA".into(), "__CUSTOM".into()));
            if reverse {
                header
                    .segment_renames
                    .insert(0, ("__absent".into(), "__CUSTOM".into()));
            }
            let (_, sections) = run(
                routed_inputs(
                    vec![section("__original", 0, false), {
                        let mut empty = section("__data", 0, false);
                        empty.size = 0;
                        empty
                    }],
                    &header,
                ),
                &header,
                arch,
                OutputMode::Dylib,
                None,
            );
            assert_eq!(sections[0].segname, "__CUSTOM");
            assert_eq!(sections[0].sectname, "__final");
        }
    }
}

#[test]
fn explicit_section_placement_overrides_automatic_const_data() {
    for name in ["__const", "__original"] {
        let mut header = HeaderOptions {
            data_const: Some(true),
            ..HeaderOptions::default()
        };
        header.section_renames.push([
            "__DATA".into(),
            name.into(),
            "__DATA".into(),
            "__const".into(),
        ]);
        // A distinct target proves the explicit placement was applied.
        header.section_renames[0][3] = "__placed".into();
        let (_, sections) = run(
            routed_inputs(vec![section(name, 0, false)], &header),
            &header,
            Arch::Arm64,
            OutputMode::Dylib,
            None,
        );
        assert_eq!(sections[0].segname, "__DATA");
        assert_eq!(sections[0].sectname, "__placed");
    }
    let mut header = HeaderOptions {
        data_const: Some(true),
        ..HeaderOptions::default()
    };
    header.section_renames.push([
        "__DATA".into(),
        "__original".into(),
        "__DATA".into(),
        "__const".into(),
    ]);
    let (_, sections) = run(
        routed_inputs(vec![section("__original", 0, false)], &header),
        &header,
        Arch::Arm64,
        OutputMode::Dylib,
        None,
    );
    assert_eq!(sections[0].segname, "__DATA");
}

#[test]
fn thread_variable_descriptors_have_pointer_alignment() {
    use bald_macho_types::S_THREAD_LOCAL_VARIABLES;
    for arch in [Arch::Arm64, Arch::X86_64] {
        for alignment in [0, 1, 3, 5] {
            let mut data = section("__data", 0, false);
            data.align_pow2 = 0;
            data.size = 1;
            let mut descriptor = section("__thread_vars", S_THREAD_LOCAL_VARIABLES, false);
            descriptor.align_pow2 = alignment;
            descriptor.size = 24;
            let sections = vec![data, descriptor];
            let header = HeaderOptions::default();
            let fresh = run(sections.clone(), &header, arch, OutputMode::Dylib, None);
            let descriptor = &fresh.1[1];
            assert_eq!(descriptor.align_pow2, alignment.max(3));
            assert_eq!(descriptor.addr % 8, 0);
            assert_eq!(descriptor.offset % 8, 0);
            assert!(descriptor.addr > fresh.1[0].addr);
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("cache");
            let cold = session(&path);
            assert_eq!(
                snapshot(&run(
                    sections.clone(),
                    &header,
                    arch,
                    OutputMode::Dylib,
                    Some(&cold)
                )),
                snapshot(&fresh)
            );
            cold.save();
            let warm = session(&path);
            assert_eq!(
                snapshot(&run(
                    sections,
                    &header,
                    arch,
                    OutputMode::Dylib,
                    Some(&warm)
                )),
                snapshot(&fresh)
            );
        }
    }
}
