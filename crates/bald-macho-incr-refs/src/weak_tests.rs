use super::global_constraints;
use bald_macho_core::Def;
use bald_macho_ids::{InputSectionId, InputSymbolId, ObjectId};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameTable, ObjectNames};
use bald_macho_types::{CPU_TYPE_X86_64, N_EXT, N_SECT, N_WEAK_DEF, Nlist64};
use rustc_hash::FxHashMap;

#[test]
fn weak_flags_keep_the_selected_owner_atom_value_and_name() {
    let mut names = NameTable::default();
    let same = names.intern_unchecked(b"_same");
    let other = names.intern_unchecked(b"_other");
    let alias = names.intern_unchecked(b"_alias");
    let symbol = |weak, value| Nlist64 {
        n_strx: 0,
        n_type: N_EXT | N_SECT,
        n_sect: 1,
        n_desc: if weak { N_WEAK_DEF } else { 0 },
        n_value: value,
    };
    let mut first = MachoObject::empty(CPU_TYPE_X86_64);
    first.symbols = vec![
        symbol(false, 16),
        symbol(true, 16),
        symbol(true, 16),
        symbol(true, 17),
    ];
    first.sym_sect = [0, 4097, 0, 0].map(InputSectionId::from_u32).to_vec();
    let mut second = MachoObject::empty(CPU_TYPE_X86_64);
    second.symbols = vec![symbol(true, 16)];
    second.sym_sect = vec![InputSectionId::from_u32(0)];
    // A local weak symbol must still follow the former weak predicate.
    first.symbols[2].n_type &= !N_EXT;
    let objects = [first, second];
    let mut object_names = ObjectNames::with_capacity(2, 5);
    object_names.start_object();
    for name in [same, same, other, same] {
        object_names.push(name);
    }
    object_names.start_object();
    object_names.push(same);
    object_names.finish();
    let definition = |oi, section, value| Def::Section {
        obj: ObjectId::from_usize_unchecked(oi),
        sect: InputSectionId::from_usize_unchecked(section),
        value,
    };
    let definer = |_, def: &Def| match def {
        Def::Section { obj, .. } => bald_id::NonMaxU32::new(obj.get()),
        Def::Common { .. } | Def::Absolute { .. } => None,
    };
    let globals = FxHashMap::from_iter([
        (same, definition(0, 0, 16)),
        (other, definition(0, 0, 16)),
        (alias, definition(0, 0, 16)),
    ]);
    let (outside, weak) = global_constraints(&objects, &object_names, &globals, definer);
    assert!(!weak.contains(&same));
    assert!(!weak.contains(&alias));
    assert!(weak.contains(&other));
    assert!(outside.contains(&same));
    assert!(!outside.contains(&other));
    // Compare the previous producer's exact predicate across all coordinates.
    for (oi, object) in objects.iter().enumerate() {
        for section in [0, 1, 4097] {
            for value in 16..19 {
                for name in [same, other, alias] {
                    let previous = object.symbols.iter().enumerate().any(|(si, symbol)| {
                        symbol.is_weak_def()
                            && symbol.n_value == value
                            && object.sym_sect[si].index() == section
                            && object_names.get(InputSymbolId::from_indices_unchecked(oi, si))
                                == name
                    });
                    let globals = FxHashMap::from_iter([(name, definition(oi, section, value))]);
                    let (outside, weak) =
                        global_constraints(&objects, &object_names, &globals, definer);
                    assert_eq!(weak.contains(&name), previous);
                    let previous_outside = objects.iter().enumerate().any(|(other_oi, other)| {
                        other_oi != oi
                            && other.symbols.iter().enumerate().any(|(si, symbol)| {
                                !symbol.is_stab()
                                    && symbol.is_ext()
                                    && object_names
                                        .get(InputSymbolId::from_indices_unchecked(other_oi, si))
                                        == name
                            })
                    });
                    assert_eq!(outside.contains(&name), previous_outside);
                }
            }
        }
    }
    for def in [Def::Common { addr: 16 }, Def::Absolute { value: 16 }] {
        let globals = FxHashMap::from_iter([(other, def)]);
        let (_, weak) = global_constraints(&objects, &object_names, &globals, definer);
        assert!(!weak.contains(&other));
    }
}
