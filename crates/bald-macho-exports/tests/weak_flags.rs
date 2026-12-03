use bald_macho_core::{Def, MachoPlacements, OutSec, OutputMode, Placement};
use bald_macho_exports::{ExportInputs, collect};
use bald_macho_ids::{AtomId, ObjectId, OutputSectionId};
use bald_macho_names::{NameTable, ObjectNames};
use bald_symbol_pattern::bytes::BytePattern;
use rustc_hash::{FxHashMap, FxHashSet};
use std::process::Command;

#[test]
fn exported_weak_definitions_and_strong_dylib_overrides_remain_distinct() {
    let directory = std::env::temp_dir().join(format!("bald-weak-exports-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    for arch in ["arm64", "x86_64"] {
        for weak in [false, true] {
            let source = directory.join("input.c");
            let output = directory.join("input.o");
            std::fs::write(
                &source,
                format!("{} int api(void) {{ return 7; }}\n", if weak { "__attribute__((weak))" } else { "" }),
            )
            .unwrap();
            let result = Command::new("clang")
                .args(["-target", &format!("{arch}-apple-macos13"), "-O1", "-c"])
                .arg(&source)
                .arg("-o")
                .arg(&output)
                .output()
                .unwrap();
            assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
            let bytes = std::fs::read(&output).unwrap();
            let objects = [bald_macho_input::parse_bytes("input.o".into(), &bytes).unwrap()];
            let object = &objects[0];
            let mut names = NameTable::default();
            let mut object_names = ObjectNames::default();
            let mut globals = FxHashMap::default();
            object_names.start_object();
            for (index, symbol) in object.symbols.iter().enumerate() {
                let name = names.intern_unchecked(object.sym_name(symbol));
                object_names.push(name);
                if symbol.is_ext() && symbol.is_defined_sect() {
                    globals.insert(
                        name,
                        Def::Section {
                            obj: ObjectId::from_usize_unchecked(0),
                            sect: object.sym_sect[index],
                            value: symbol.n_value,
                        },
                    );
                }
            }
            object_names.finish();
            let mut placements = MachoPlacements::new([object.sections.len()]);
            let sections: Vec<_> = object
                .sections
                .iter()
                .enumerate()
                .map(|(index, section)| {
                    placements.set(
                        AtomId::from_indices_unchecked(0, index),
                        Some(Placement { out_sec: OutputSectionId::from_usize_unchecked(index), offset: 0 }),
                    );
                    OutSec {
                        segname: section.segname.to_string(),
                        sectname: section.sectname.to_string(),
                        flags: section.flags,
                        align_pow2: section.align_pow2,
                        size: section.size,
                        addr: section.addr,
                        offset: 0,
                        zerofill: false,
                        reserved1: 0,
                        reserved2: 0,
                        parts: Vec::new(),
                    }
                })
                .collect();
            let hidden_weak = FxHashSet::default();
            for dylib_weak in [false, true] {
                let dylib_weak_exports: FxHashSet<_> =
                    if dylib_weak { [b"_api".as_slice()].into_iter().collect() } else { FxHashSet::default() };
                for hidden in [false, true] {
                    let patterns = [BytePattern::new(b"_api".to_vec())];
                    for mode in [
                        OutputMode::DynamicExecutable,
                        OutputMode::Dylib,
                        OutputMode::Bundle,
                        OutputMode::StaticExecutable,
                    ] {
                        let result = collect(&ExportInputs {
                            objects: &objects,
                            placements: &placements,
                            sections: &sections,
                            globals: &globals,
                            hidden_weak: &hidden_weak,
                            object_names: &object_names,
                            common_symbols: &[],
                            names: &names,
                            aliases: &[],
                            exported: None,
                            unexported: hidden.then_some(patterns.as_slice()),
                            dylib_weak_exports: &dylib_weak_exports,
                            mode,
                            base: 0,
                        });
                        let visible = mode.has_dyld() && !hidden;
                        assert_eq!(
                            result.weak_exports,
                            visible && weak,
                            "{arch}, weak={weak}, dylib={dylib_weak}, hidden={hidden}"
                        );
                        assert_eq!(
                            result.strong_overrides.contains(&b"_api".as_slice()),
                            visible && !weak && dylib_weak
                        );
                    }
                }
            }
        }
    }
    std::fs::remove_dir_all(directory).unwrap();
}
