use bald_args_elf::Bsymbolic;
use bald_binary_read::endian::{ByteOrder, Le};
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
use bald_test_support_resolution::empty_resolution;
use bald_version_script::DynamicList;
use rustc_hash::FxHashSet;

fn resolution<'a>(keys: &'a NameHashKeys, definition: Definition, visibility: u8) -> Resolution<'a> {
    let mut global = Global::undefined(b"kept");
    global.def = definition;
    global.visibility = visibility;
    empty_resolution(keys, vec![global])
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
    Le::put_at(&mut bytes, 16, 1u16);
    Le::put_at::<u16>(&mut bytes, 18, machine);
    Le::put_at(&mut bytes, 20, 1u32);
    Le::put_at(&mut bytes, 40, 64u64);
    Le::put_at(&mut bytes, 52, 64u16);
    Le::put_at(&mut bytes, 58, 64u16);
    Le::put_at(&mut bytes, 60, 5u16);
    Le::put_at(&mut bytes, 62, 4u16);
    for (index, name, ty, offset, size, align) in [
        (1, 1u32, 1u32, 384u64, 4u64, 4u64),
        (2, 7, 2, 392, 48, 8),
        (3, 15, 3, 440, 6, 1),
        (4, 23, 3, 448, names.len() as u64, 1),
    ] {
        let at = 64 + index * 64;
        Le::put_at::<u32>(&mut bytes, at, name);
        Le::put_at::<u32>(&mut bytes, at + 4, ty);
        Le::put_at::<u64>(&mut bytes, at + 24, offset);
        Le::put_at::<u64>(&mut bytes, at + 32, size);
        Le::put_at::<u64>(&mut bytes, at + 48, align);
    }
    Le::put_at(&mut bytes, 136, 6u64);
    Le::put_at(&mut bytes, 232, 3u32);
    Le::put_at(&mut bytes, 236, 1u32);
    Le::put_at(&mut bytes, 248, 24u64);
    Le::put_at(&mut bytes, 416, 1u32);
    bytes[420] = binding << 4 | kind;
    Le::put_at(&mut bytes, 422, 1u16);
    Le::put_at(&mut bytes, 432, 4u64);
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
    Le::put_at(&mut bytes, 16, 1u16);
    Le::put_at::<u16>(&mut bytes, 18, bald_elf_types::EM_ARM);
    Le::put_at(&mut bytes, 20, 1u32);
    Le::put_at(&mut bytes, 32, 52u32);
    Le::put_at::<u32>(&mut bytes, 36, 0x0500_0000u32);
    Le::put_at(&mut bytes, 40, 52u16);
    Le::put_at(&mut bytes, 46, 40u16);
    Le::put_at(&mut bytes, 48, 5u16);
    Le::put_at(&mut bytes, 50, 4u16);
    for (index, name, ty, offset, size, align) in [
        (1, 1u32, 1u32, 252u32, 4u32, 4u32),
        (2, 7, 2, 256, 32, 4),
        (3, 15, 3, 288, 6, 1),
        (4, 23, 3, 294, names.len() as u32, 1),
    ] {
        let at = 52 + index * 40;
        Le::put_at::<u32>(&mut bytes, at, name);
        Le::put_at::<u32>(&mut bytes, at + 4, ty);
        Le::put_at::<u32>(&mut bytes, at + 16, offset);
        Le::put_at::<u32>(&mut bytes, at + 20, size);
        Le::put_at::<u32>(&mut bytes, at + 32, align);
    }
    Le::put_at(&mut bytes, 100, 6u32);
    Le::put_at(&mut bytes, 156, 3u32);
    Le::put_at(&mut bytes, 160, 1u32);
    Le::put_at(&mut bytes, 168, 16u32);
    Le::put_at(&mut bytes, 272, 1u32);
    Le::put_at(&mut bytes, 280, 4u32);
    bytes[284] = binding << 4 | kind;
    Le::put_at(&mut bytes, 286, 1u16);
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
