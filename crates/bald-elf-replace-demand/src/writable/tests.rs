use super::preflight;
use bald_elf_replace::Changed;
use bald_elf_replace_elf::{Rela, Section, Symbol};
use bald_elf_replace_object::{Group, Object, empty};
use bald_elf_replace_plan::Pinned;
use bald_elf_types::{
    SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS, SHT_RELA, STB_GLOBAL, STB_LOCAL,
    STB_WEAK,
};
use rustc_hash::FxHashMap;

fn object(provider: bool) -> Changed<'static> {
    let mut bytes = empty().to_vec();
    let strings = bytes.len() as u64;
    bytes.extend_from_slice(b"\0root\0helper\0zeros\0");
    let relocation = bytes.len() as u64;
    bytes.extend_from_slice(
        &Rela {
            offset: 0,
            sym: if provider { 3 } else { 2 },
            kind: 1,
            addend: 0,
        }
        .encode(),
    );
    let mut object = Object::parse(Box::leak(bytes.into_boxed_slice())).unwrap();
    object.elf.sections[2].offset = strings;
    object.elf.sections[2].size = 19;
    object.elf.sections.extend([
        Section {
            kind: SHT_PROGBITS,
            flags: SHF_ALLOC | SHF_EXECINSTR,
            ..Default::default()
        },
        Section {
            kind: SHT_NOBITS,
            flags: SHF_ALLOC | SHF_WRITE,
            size: 4,
            ..Default::default()
        },
        Section {
            kind: SHT_RELA,
            offset: relocation,
            size: 24,
            entsize: 24,
            ..Default::default()
        },
    ]);
    object.relocations.extend([Some(6), None, None]);
    object.group_of.extend([None, None, None]);
    object.symbols.extend([
        Symbol {
            name: 1,
            info: (if provider { STB_LOCAL } else { STB_GLOBAL }) << 4,
            shndx: if provider { 0 } else { 4 },
            ..Default::default()
        },
        Symbol {
            name: 6,
            info: STB_GLOBAL << 4,
            shndx: if provider { 4 } else { 0 },
            ..Default::default()
        },
        Symbol {
            name: 13,
            info: STB_LOCAL << 4,
            shndx: if provider { 5 } else { 0 },
            ..Default::default()
        },
    ]);
    let mut changed = Changed {
        key: if provider { "provider" } else { "changed" }.into(),
        hash: 0,
        object,
        old: Default::default(),
    };
    if provider {
        changed.old.present = Some(FxHashMap::default());
    } else {
        changed.old.globals.insert(b"root".to_vec(), pin());
    }
    changed
}

fn pin() -> Pinned {
    Pinned {
        address: 4096,
        room: 16,
        function: true,
        size: 16,
    }
}

#[test]
fn pinned_code_reaches_new_writable_data_through_a_strong_provider() {
    let mut changed = vec![object(false), object(true)];
    assert!(
        preflight(&changed, true)
            .unwrap_err()
            .contains("early writable-data refusal")
    );
    // A root remains pinned when an edit moves its definition between units.
    changed[0].old.globals.clear();
    changed[1].old.globals.insert(b"root".to_vec(), pin());
    assert!(preflight(&changed, true).is_err());
}

#[test]
fn dead_code_and_unchanged_pins_do_not_start_the_walk() {
    let mut changed = vec![object(false), object(true)];
    changed[0].old.globals.clear();
    changed[1].old.globals.insert(b"helper".to_vec(), pin());
    assert!(preflight(&changed, true).is_ok());
    assert!(preflight(&changed, false).is_err());
}

#[test]
fn already_present_code_or_data_and_newly_selected_objects_are_allowed() {
    for present in [4, 5] {
        let mut changed = vec![object(false), object(true)];
        changed[1]
            .old
            .present
            .as_mut()
            .unwrap()
            .insert(present, 4096);
        assert!(preflight(&changed, true).is_ok());
    }
    let mut changed = vec![object(false), object(true)];
    changed[1].old.present = None;
    assert!(preflight(&changed, true).is_ok());
}

#[test]
fn weak_and_ambiguous_definitions_stay_with_the_late_proof() {
    let mut changed = vec![object(false), object(true)];
    changed[1].object.symbols[2].info = STB_WEAK << 4;
    assert!(preflight(&changed, true).is_ok());
    let changed = vec![object(false), object(true), object(true)];
    assert!(preflight(&changed, true).is_ok());
}

#[test]
fn local_undefined_references_do_not_follow_global_providers() {
    let mut changed = vec![object(false), object(true)];
    changed[0].object.symbols[2].info = STB_LOCAL << 4;
    assert!(preflight(&changed, true).is_ok());
}

#[test]
fn comdat_roots_and_providers_stay_with_the_late_proof() {
    for k in [0, 1] {
        let mut changed = vec![object(false), object(true)];
        changed[k].object.groups.push(Group {
            signature: b"signature",
            comdat: true,
            members: vec![4],
        });
        assert!(preflight(&changed, true).is_ok());
    }
}
