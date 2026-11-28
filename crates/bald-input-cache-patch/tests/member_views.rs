use bald_binary_read::endian::{ByteOrder, Le};
use bald_elf_drift::Member;
use bald_input_cache_patch::{PatchFile, PatchPlan};
use bald_input_types::SectionId;

fn object() -> Vec<u8> {
    let names = b"\0.debug_custom\0.shstrtab\0";
    let mut data = vec![0; 256];
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    Le::put_at(&mut data, 16, 1u16);
    Le::put_at(&mut data, 18, 62u16);
    Le::put_at(&mut data, 20, 1u32);
    Le::put_at(&mut data, 40, 64u64);
    Le::put_at(&mut data, 52, 64u16);
    Le::put_at(&mut data, 58, 64u16);
    Le::put_at(&mut data, 60, 3u16);
    Le::put_at(&mut data, 62, 2u16);
    Le::put_at(&mut data, 128, 1u32);
    Le::put_at(&mut data, 132, 1u32);
    Le::put_at(&mut data, 192, 15u32);
    Le::put_at(&mut data, 196, 3u32);
    Le::put_at(&mut data, 216, 256u64);
    Le::put_at(&mut data, 224, names.len() as u64);
    data.extend_from_slice(names);
    data
}
#[test]
fn archive_selectors_use_each_members_own_path_names_flags_and_ids() {
    let member = object();
    let sections = vec![SectionId::from_u32(1)];
    let mut data = b"!<arch>\n".to_vec();
    data.extend_from_slice(&member);
    let mut plan = PatchPlan {
        lld: false,
        originals: Vec::new(),
        repairs: Vec::new(),
        code_rewrites: Vec::new(),
        metadata: None,
        build_id: None,
        files: vec![PatchFile {
            protected_tails: Vec::new(),
            route_changes: Vec::new(),
            member_drifts: Some(
                vec![Member { data: 8..data.len(), path: "lib.a(a.o)".into(), sections }].into_boxed_slice(),
            ),
            branches_changed: false,
            symbol_sizes_changed: false,
            path: "lib.a".into(),
            input_size: data.len() as u64,
            data: data.into(),
            secs: Vec::new(),
            drifted: Vec::new(),
            symsize_commits: Vec::new(),
            note_size_off: 0,
            note_mtime_off: 0,
            note_chash_off: 0,
            entry_mtime_off: 0,
            new_chash: 0,
            new_patch_check: 0,
            additional_checks: Vec::new(),
            key_renames: Vec::new(),
            verified_time: None,
        }],
    };
    assert!(
        plan.changes_gdb_index_sources(|path, name, flags| path == "lib.a(a.o)"
            && name == b".debug_custom"
            && flags == 0)
    );
    assert!(!plan.changes_gdb_index_sources(|path, _, _| path == "lib.a(z.o)"));
    plan.files[0].member_drifts.as_mut().unwrap()[0].data.end += 1;
    assert!(plan.changes_gdb_index_sources(|_, _, _| false));
}
