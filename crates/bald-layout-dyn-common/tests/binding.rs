use bald_args_elf::Bsymbolic;
use bald_elf_types::{
    EM_AARCH64, EM_PPC64, STB_GLOBAL, STB_GNU_UNIQUE, STB_WEAK, STT_FUNC, STT_GNU_IFUNC, STT_NOTYPE, STT_OBJECT,
    STT_TLS,
};
use bald_input_name::{NameHashContext, NameHashKeys};
use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;
use bald_input_types::{GlobalId, InputSymbolId};
use bald_layout_dyn_common::binding::BindingPolicy;
use bald_resolve_types::{Definition, Global, Resolution, ScriptSection, ScriptSymbol};
use bald_version_script::DynamicList;
use rustc_hash::FxHashSet;

fn resolution<'a>(keys: &'a NameHashKeys, definition: Definition, visibility: u8) -> Resolution<'a> {
    let mut global = Global::undefined(b"kept");
    global.def = definition;
    global.visibility = visibility;
    Resolution {
        lld_symbol_ranks: Vec::new(),
        lazy_definitions: Vec::new(),
        lazy_default_versions: Vec::new(),
        name_hash_keys: keys,
        globals: vec![global],
        file_globals: Vec::new(),
        shards: Vec::new(),
        start_stop_defined: Vec::new(),
        start_stop_renamed: Vec::new(),
        linker_aliases: Vec::new(),
        defsym_aliases: Vec::new(),
        has_common: false,
        undefined: Vec::new(),
        undefined_tail: 0,
        positional_history: Vec::new(),
        strong_dynamic_references: Vec::new(),
        absolute_assigned: Vec::new(),
        fixed_assigned: Vec::new(),
        moving_absolute_assigned: Vec::new(),
        script_symbols: Vec::new(),
        dso_name_globals: Vec::new(),
        rejected_symbols: Default::default(),
        active_script_provides: Default::default(),
        inherited_version_nodes: None,
        original_script_defs: Default::default(),
        discarded_dynamic_sizes: Default::default(),
        excluded_visibility: None,
        undefined_assigned: Vec::new(),
        script_sections: None,
        cross_ref_sections: None,
        gc_parents: None,
    }
}
fn policy(lld: bool, excluded: &FxHashSet<Vec<u8>>) -> BindingPolicy<'_> {
    BindingPolicy {
        shared: true,
        bsymbolic: Bsymbolic::Off,
        dynamic_list: None,
        dynamic_list_symbolic: false,
        dynamic_data: false,
        version_script: None,
        exclude_libs: &[],
        lld,
        excluded_lto_symbols: excluded,
    }
}
/// One ordinary ELF definition: classification reads its actual type and binding.
fn object(machine: u16, binding: u8, kind: u8) -> Vec<u8> {
    let names = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";
    let mut bytes = vec![0; 448 + names.len()];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&1u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&machine.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&5u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&4u16.to_le_bytes());
    for (index, name, ty, offset, size, align) in [
        (1, 1u32, 1u32, 384u64, 4u64, 4u64),
        (2, 7, 2, 392, 48, 8),
        (3, 15, 3, 440, 6, 1),
        (4, 23, 3, 448, names.len() as u64, 1),
    ] {
        let at = 64 + index * 64;
        bytes[at..at + 4].copy_from_slice(&name.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&ty.to_le_bytes());
        bytes[at + 24..at + 32].copy_from_slice(&offset.to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
        bytes[at + 48..at + 56].copy_from_slice(&align.to_le_bytes());
    }
    bytes[136..144].copy_from_slice(&6u64.to_le_bytes());
    bytes[232..236].copy_from_slice(&3u32.to_le_bytes());
    bytes[236..240].copy_from_slice(&1u32.to_le_bytes());
    bytes[248..256].copy_from_slice(&24u64.to_le_bytes());
    bytes[416..420].copy_from_slice(&1u32.to_le_bytes());
    bytes[420] = binding << 4 | kind;
    bytes[422..424].copy_from_slice(&1u16.to_le_bytes());
    bytes[432..440].copy_from_slice(&4u64.to_le_bytes());
    bytes[440..446].copy_from_slice(b"\0kept\0");
    bytes[448..].copy_from_slice(names);
    bytes
}

#[test]
fn default_export_binding_preserves_visibility_and_symbol_types() {
    let storage = LinkStorage::new();
    let keys = NameHashContext::default();
    let excluded = FxHashSet::default();
    let id = GlobalId::from_usize_unchecked(0);
    for kind in [STT_NOTYPE, STT_FUNC, STT_OBJECT, STT_TLS, STT_GNU_IFUNC] {
        for binding in [STB_GLOBAL, STB_WEAK, STB_GNU_UNIQUE] {
            let bytes = object(EM_AARCH64, binding, kind);
            let file = parse_object(&storage, "binding.o", &bytes).unwrap();
            for lld in [false, true] {
                for visibility in [0, 3] {
                    let resolution = resolution(
                        keys.keys(),
                        Definition::Section(InputSymbolId::from_usize_unchecked(0, 1)),
                        visibility,
                    );
                    // GNU AArch64 keeps symbol-indexed address relocations for
                    // all five protected types, including NOTYPE and TLS.
                    let expected = visibility == 0 || !lld;
                    assert_eq!(
                        policy(lld, &excluded).preemptible_export(&[file], &resolution, id, true),
                        expected,
                        "lld={lld} kind={kind} binding={binding} visibility={visibility}"
                    );
                }
            }
        }
    }
}

#[test]
fn symbolic_and_dynamic_lists_still_select_their_exceptions() {
    let storage = LinkStorage::new();
    let keys = NameHashContext::default();
    let excluded = FxHashSet::default();
    let id = GlobalId::from_usize_unchecked(0);
    let mut included = DynamicList::default();
    included.add_str("kept");
    let mut excluded_names = DynamicList::default();
    excluded_names.add_str("other");
    for kind in [STT_FUNC, STT_OBJECT] {
        for binding in [STB_GLOBAL, STB_WEAK] {
            let bytes = object(EM_AARCH64, binding, kind);
            let file = parse_object(&storage, "symbolic.o", &bytes).unwrap();
            let resolution = resolution(keys.keys(), Definition::Section(InputSymbolId::from_usize_unchecked(0, 1)), 0);
            for lld in [false, true] {
                let base = policy(lld, &excluded);
                assert!(!BindingPolicy { bsymbolic: Bsymbolic::All, ..base }.preemptible_export(
                    &[file],
                    &resolution,
                    id,
                    true
                ));
                assert_eq!(
                    BindingPolicy { bsymbolic: Bsymbolic::NonWeak, ..base }.preemptible_export(
                        &[file],
                        &resolution,
                        id,
                        true
                    ),
                    binding == STB_WEAK
                );
                assert!(
                    BindingPolicy { bsymbolic: Bsymbolic::All, dynamic_list: Some(&included), ..base }
                        .preemptible_export(&[file], &resolution, id, true)
                );
                assert!(
                    !BindingPolicy { bsymbolic: Bsymbolic::All, dynamic_list: Some(&excluded_names), ..base }
                        .preemptible_export(&[file], &resolution, id, true)
                );
                assert!(BindingPolicy { dynamic_list: Some(&excluded_names), ..base }.preemptible_export(
                    &[file],
                    &resolution,
                    id,
                    true
                ));
                assert!(!BindingPolicy { dynamic_list_symbolic: true, ..base }.preemptible_export(
                    &[file],
                    &resolution,
                    id,
                    true
                ));
                assert!(
                    BindingPolicy { dynamic_list_symbolic: true, dynamic_list: Some(&included), ..base }
                        .preemptible_export(&[file], &resolution, id, true)
                );
            }
        }
    }
}

#[test]
fn gnu_backend_tls_keeps_its_symbolic_and_dynamic_list_rules() {
    let storage = LinkStorage::new();
    let keys = NameHashContext::default();
    let excluded = FxHashSet::default();
    let id = GlobalId::from_usize_unchecked(0);
    let mut included = DynamicList::default();
    included.add_str("kept");
    for machine in [EM_AARCH64, EM_PPC64] {
        let bytes = object(machine, STB_GLOBAL, STT_TLS);
        let file = parse_object(&storage, "tls.o", &bytes).unwrap();
        let resolution = resolution(keys.keys(), Definition::Section(InputSymbolId::from_usize_unchecked(0, 1)), 0);
        let base = policy(false, &excluded);
        assert!(base.preemptible_export(&[file], &resolution, id, true));
        assert_eq!(
            BindingPolicy { bsymbolic: Bsymbolic::All, ..base }.preemptible_export(&[file], &resolution, id, true),
            machine == EM_AARCH64
        );
        assert!(BindingPolicy { bsymbolic: Bsymbolic::All, dynamic_list: Some(&included), ..base }.preemptible_export(
            &[file],
            &resolution,
            id,
            true
        ));
    }
}

#[test]
fn missing_raw_metadata_script_types_and_start_stop_keep_their_binding() {
    let keys = NameHashContext::default();
    let excluded = FxHashSet::default();
    let id = GlobalId::from_usize_unchecked(0);
    for definition in [
        Definition::Common { size: 4, align: 4 },
        Definition::Absolute { value: 7, size: 4, sym_type: STT_FUNC, version_name: false },
        Definition::LinkerDefined,
        Definition::WeakUndef,
    ] {
        for lld in [false, true] {
            for visibility in [0, 3] {
                let resolution = resolution(keys.keys(), definition, visibility);
                assert_eq!(policy(lld, &excluded).preemptible_export(&[], &resolution, id, true), visibility == 0);
            }
        }
    }
    let mut scripted = resolution(keys.keys(), Definition::LinkerDefined, 3);
    scripted.script_symbols.push(ScriptSymbol {
        thumb: false,
        global: id,
        sym_type: STT_FUNC,
        section: ScriptSection::Evaluated,
        alias: None,
    });
    assert!(policy(false, &excluded).preemptible_export(&[], &scripted, id, true));
    assert!(!policy(true, &excluded).preemptible_export(&[], &scripted, id, true));
    scripted.globals[0].visibility = 0;
    scripted.start_stop_defined.push(id);
    assert!(!policy(false, &excluded).preemptible_export(&[], &scripted, id, true));
    assert!(policy(true, &excluded).preemptible_export(&[], &scripted, id, true));
}

/// A valid ELF32 ARM metadata fixture, with one actual global definition.
fn arm_object(binding: u8, kind: u8) -> Vec<u8> {
    let names = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";
    let mut bytes = vec![0; 294 + names.len()];
    bytes[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    bytes[16..18].copy_from_slice(&1u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&bald_elf_types::EM_ARM.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[32..36].copy_from_slice(&52u32.to_le_bytes());
    bytes[36..40].copy_from_slice(&0x0500_0000u32.to_le_bytes());
    bytes[40..42].copy_from_slice(&52u16.to_le_bytes());
    bytes[46..48].copy_from_slice(&40u16.to_le_bytes());
    bytes[48..50].copy_from_slice(&5u16.to_le_bytes());
    bytes[50..52].copy_from_slice(&4u16.to_le_bytes());
    for (index, name, ty, offset, size, align) in [
        (1, 1u32, 1u32, 252u32, 4u32, 4u32),
        (2, 7, 2, 256, 32, 4),
        (3, 15, 3, 288, 6, 1),
        (4, 23, 3, 294, names.len() as u32, 1),
    ] {
        let at = 52 + index * 40;
        bytes[at..at + 4].copy_from_slice(&name.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&ty.to_le_bytes());
        bytes[at + 16..at + 20].copy_from_slice(&offset.to_le_bytes());
        bytes[at + 20..at + 24].copy_from_slice(&size.to_le_bytes());
        bytes[at + 32..at + 36].copy_from_slice(&align.to_le_bytes());
    }
    bytes[100..104].copy_from_slice(&6u32.to_le_bytes());
    bytes[156..160].copy_from_slice(&3u32.to_le_bytes());
    bytes[160..164].copy_from_slice(&1u32.to_le_bytes());
    bytes[168..172].copy_from_slice(&16u32.to_le_bytes());
    bytes[272..276].copy_from_slice(&1u32.to_le_bytes());
    bytes[280..284].copy_from_slice(&4u32.to_le_bytes());
    bytes[284] = binding << 4 | kind;
    bytes[286..288].copy_from_slice(&1u16.to_le_bytes());
    bytes[288..294].copy_from_slice(b"\0kept\0");
    bytes[294..].copy_from_slice(names);
    bytes
}

#[test]
fn gnu_arm_ifunc_binding_keeps_function_weak_and_dynamic_list_rules() {
    let storage = LinkStorage::new();
    let keys = NameHashContext::default();
    let excluded = FxHashSet::default();
    let id = GlobalId::from_usize_unchecked(0);
    let mut included = DynamicList::default();
    included.add_str("kept");
    for binding in [STB_GLOBAL, STB_WEAK] {
        for kind in [STT_FUNC, STT_GNU_IFUNC] {
            let bytes = arm_object(binding, kind);
            let file = parse_object(&storage, "arm.o", &bytes).unwrap();
            let resolution = resolution(keys.keys(), Definition::Section(InputSymbolId::from_usize_unchecked(0, 1)), 0);
            let base = policy(false, &excluded);
            for has_plt in [false, true] {
                assert!(!BindingPolicy { bsymbolic: Bsymbolic::Functions, ..base }.preemptible_export(
                    &[file],
                    &resolution,
                    id,
                    has_plt
                ));
                assert!(!BindingPolicy { bsymbolic: Bsymbolic::All, ..base }.preemptible_export(
                    &[file],
                    &resolution,
                    id,
                    has_plt
                ));
                assert_eq!(
                    BindingPolicy { bsymbolic: Bsymbolic::NonWeakFunctions, ..base }.preemptible_export(
                        &[file],
                        &resolution,
                        id,
                        has_plt
                    ),
                    binding == STB_WEAK
                );
                assert!(
                    BindingPolicy { bsymbolic: Bsymbolic::Functions, dynamic_list: Some(&included), ..base }
                        .preemptible_export(&[file], &resolution, id, has_plt)
                );
            }
        }
    }
    // The called-IFUNC exception remains a GNU AArch64 backend rule.
    let bytes = object(EM_AARCH64, STB_GLOBAL, STT_GNU_IFUNC);
    let file = parse_object(&storage, "aarch64.o", &bytes).unwrap();
    let resolution = resolution(keys.keys(), Definition::Section(InputSymbolId::from_usize_unchecked(0, 1)), 0);
    let base = BindingPolicy { bsymbolic: Bsymbolic::Functions, ..policy(false, &excluded) };
    assert!(base.preemptible_export(&[file], &resolution, id, true));
    assert!(!base.preemptible_export(&[file], &resolution, id, false));
}

#[test]
fn gnu_protected_word_binding_follows_the_target_backend() {
    let storage = LinkStorage::new();
    let keys = NameHashContext::default();
    let excluded = FxHashSet::default();
    let id = GlobalId::from_usize_unchecked(0);
    for machine in [bald_elf_types::EM_X86_64, bald_elf_types::EM_PPC64] {
        for kind in [STT_OBJECT, STT_FUNC] {
            let bytes = object(machine, STB_GLOBAL, kind);
            let file = parse_object(&storage, "protected.o", &bytes).unwrap();
            let resolution = resolution(keys.keys(), Definition::Section(InputSymbolId::from_usize_unchecked(0, 1)), 3);
            assert_eq!(
                policy(false, &excluded).preemptible_export(&[file], &resolution, id, true),
                machine == bald_elf_types::EM_X86_64 || kind == STT_FUNC,
                "machine={machine}, kind={kind}",
            );
            assert!(!policy(true, &excluded).preemptible_export(&[file], &resolution, id, true));
        }
    }
}
