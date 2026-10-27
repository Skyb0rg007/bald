use bald_elf_drift::Member;
use bald_input_cache_patch::{PatchFile, PatchPlan};
use bald_input_types::SectionId;

fn object() -> Vec<u8> {
    let names = b"\0.debug_custom\0.shstrtab\0";
    let mut data = vec![0; 256];
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    data[16..18].copy_from_slice(&1u16.to_le_bytes());
    data[18..20].copy_from_slice(&62u16.to_le_bytes());
    data[20..24].copy_from_slice(&1u32.to_le_bytes());
    data[40..48].copy_from_slice(&64u64.to_le_bytes());
    data[52..54].copy_from_slice(&64u16.to_le_bytes());
    data[58..60].copy_from_slice(&64u16.to_le_bytes());
    data[60..62].copy_from_slice(&3u16.to_le_bytes());
    data[62..64].copy_from_slice(&2u16.to_le_bytes());
    data[128..132].copy_from_slice(&1u32.to_le_bytes());
    data[132..136].copy_from_slice(&1u32.to_le_bytes());
    data[192..196].copy_from_slice(&15u32.to_le_bytes());
    data[196..200].copy_from_slice(&3u32.to_le_bytes());
    data[216..224].copy_from_slice(&256u64.to_le_bytes());
    data[224..232].copy_from_slice(&(names.len() as u64).to_le_bytes());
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
        build_id: None,
        files: vec![PatchFile {
            protected_tails: Vec::new(),
            route_changes: Vec::new(),
            member_drifts: Some(
                vec![Member {
                    data: 8..data.len(),
                    path: "lib.a(a.o)".into(),
                    sections,
                }]
                .into_boxed_slice(),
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
