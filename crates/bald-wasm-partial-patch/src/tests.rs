use crate::Patcher;
use crate::reuse::encode;
use bald_wasm_compress::compress::{Location, rewrite};
use bald_wasm_object::object::relocations::{Representation, Wide};
use bald_wasm_object::object::{Chunk, Object, Reloc, Symbol};
use bald_wasm_partial_types::Resolution;
use bald_wasm_values::values::{IndexedValues, ResolutionCache, TableIndices};
use hashbrown::HashMap;

type Outcome = Result<Vec<u8>, String>;
struct Fixture {
    objects: Vec<Object<'static>>,
    resolution: Resolution<'static>,
    ids: IndexedValues<u32>,
    types: Vec<Vec<u32>>,
    got: HashMap<(usize, usize), u32>,
    values: IndexedValues<u32>,
    code: HashMap<(usize, usize), Location>,
    addresses: IndexedValues<u64>,
    offsets: IndexedValues<usize>,
    sections: HashMap<(usize, usize), u64>,
    relocation: Reloc,
    place: u64,
    debug: bool,
}
impl Fixture {
    fn new(kind: u8) -> Self {
        let symbol = Symbol {
            kind: 1,
            flags: 2,
            index: 0,
            offset: 4,
            size: 4,
            alignment: 2,
            name: "target",
        };
        let object = Object {
            symbols: vec![symbol.clone(), symbol],
            ..Object::default()
        };
        let canonical = Default::default();
        // Type inference from Resolution keeps the defining table an implementation detail.
        let resolution = Resolution {
            canonical,
            cache: ResolutionCache::new([2]),
        };
        let mut f = Self {
            objects: vec![object],
            resolution,
            ids: IndexedValues::from_entries([2], [((0, 0), 7), ((0, 1), 7)]),
            types: vec![vec![3, 3]],
            got: HashMap::new(),
            values: IndexedValues::from_entries([2], [((0, 0), 9), ((0, 1), 9)]),
            code: HashMap::new(),
            addresses: IndexedValues::from_entries([1], [((0, 0), 64)]),
            offsets: IndexedValues::from_entries([1], [((0, 0), 16)]),
            sections: HashMap::from([((0, 0), 0), ((0, 1), 0)]),
            relocation: Reloc {
                kind,
                offset: 1,
                index: 0,
                addend: 0,
            },
            place: 32,
            debug: false,
        };
        f.resolution.canonical.entry("target").or_insert((0, 0));
        f.code_start(20);
        f
    }
    fn code_start(&mut self, start: u32) {
        let (_, mut location) =
            rewrite(&[0, 0x0b], std::iter::empty::<Reloc>(), vec![], false).unwrap();
        location.start = start;
        self.code.insert((0, 0), location);
    }
    fn evaluate(&mut self) -> ([u8; 16], Outcome) {
        let rel = self.relocation.clone();
        self.objects[0].relocations = Wide::finish(vec![rel.clone()]);
        let bytes = vec![0; rel.width() + 2];
        let mut chunk = Chunk::new(&bytes, 0);
        chunk.relocs = 0..1;
        let patcher = Patcher {
            table_indices: &TableIndices::new(&[9, 128, 4096], 9),
            code_starts: &HashMap::new(),
            section_offsets: &self.sections,
            replan: None,
            objects: &self.objects,
            resolution: &self.resolution,
            symbol_ids: &self.ids,
            type_maps: &self.types,
            got: &self.got,
            values: &self.values,
            code_locations: &self.code,
            segment_addresses: &self.addresses,
            segment_offsets: &self.offsets,
        };
        let key = patcher.reuse_key(
            0,
            &chunk,
            self.debug,
            self.place,
            &[(rel.clone(), rel.width())],
        );
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            patcher.patch(0, &chunk, None, self.debug, self.place)
        }))
        .map_err(|_| "arithmetic overflow".to_string())
        .and_then(|r| r.map_err(|e| format!("{e:#}")))
        .map(|(body, relocs)| encode(&body, &relocs));
        (key, result)
    }
}

#[test]
fn equal_proofs_preserve_results_or_current_failures_for_every_form() {
    for kind in 0..=27 {
        let mut base = Fixture::new(kind);
        let (key, result) = base.evaluate();
        assert!(result.is_ok(), "kind={kind}: {result:?}");
        for change in 0..22 {
            let mut edited = Fixture::new(kind);
            match change {
                0 => {
                    edited.place = 4096;
                }
                1 => {
                    edited.addresses.insert((0, 0), 4096);
                }
                2 => {
                    edited.offsets.insert((0, 0), 128);
                }
                3 => {
                    edited.values.insert((0, 0), 127);
                }
                4 => {
                    edited.got.insert((0, 0), 127);
                }
                5 => {
                    edited.ids.insert((0, 0), 128);
                }
                6 => {
                    edited.ids = IndexedValues::new([2]);
                }
                7 => {
                    edited.values = IndexedValues::new([2]);
                }
                8 => {
                    edited.addresses = IndexedValues::new([1]);
                }
                9 => {
                    edited.offsets = IndexedValues::new([1]);
                }
                10 => {
                    edited.objects[0].symbols[0].offset = 128;
                }
                11 => {
                    edited.objects[0].symbols[0].flags |= 0x10;
                }
                12 => {
                    edited.objects[0].symbols[0].flags = 3;
                }
                13 => {
                    edited.objects[0].symbols[0].flags |= 0x200;
                }
                14 => {
                    edited.types[0][0] = 128;
                }
                15 => {
                    edited.code_start(128);
                }
                16 => {
                    edited.code.clear();
                }
                17 => {
                    edited.objects[0].symbols[0].index = 1;
                }
                18 => {
                    edited.objects[0].symbols[0].kind = 0;
                }
                20 => {
                    edited.sections.insert((0, 0), 128);
                }
                21 => {
                    edited.sections.clear();
                }
                _ => {
                    edited.objects[0].symbols[0].offset = 5;
                    edited.addresses.insert((0, 0), u64::MAX);
                    edited.offsets.insert((0, 0), usize::MAX);
                }
            }
            let (other_key, other_result) = edited.evaluate();
            if other_key == key {
                assert_eq!(result, other_result, "kind={kind}, change={change}");
            }
        }
    }
}

#[test]
fn physical_indices_and_unused_symbol_metadata_do_not_invalidate_fields() {
    for kind in 0..=27 {
        let mut original = Fixture::new(kind);
        let expected = original.evaluate();
        for reindex in [false, true] {
            let mut edited = Fixture::new(kind);
            let symbol = if reindex {
                edited.relocation.index = 1;
                1
            } else {
                0
            };
            let symbol = &mut edited.objects[0].symbols[symbol];
            symbol.size = 4096;
            symbol.alignment = 4;
            symbol.name = "renamed";
            symbol.flags |= 4;
            assert_eq!(
                expected,
                edited.evaluate(),
                "kind={kind}, reindex={reindex}"
            );
        }
    }
}

#[test]
fn got_fields_ignore_shadowed_values_and_other_forms_ignore_got() {
    for kind in 0..=27 {
        let mut before = Fixture::new(kind);
        if matches!(kind, 7 | 13) {
            before.got.insert((0, 0), 127);
        }
        let expected = before.evaluate();
        if matches!(kind, 7 | 13) {
            before.values.insert((0, 0), 4096);
        } else {
            before.got.insert((0, 0), 4096);
        }
        assert_eq!(expected, before.evaluate(), "kind={kind}");
    }
}

#[test]
fn debug_discard_tombstones_ignore_dead_bindings_but_live_errors_remain() {
    for kind in 0..=27 {
        if kind == 6 {
            continue;
        }
        let mut f = Fixture::new(kind);
        f.debug = true;
        f.ids = IndexedValues::new([2]);
        let expected = f.evaluate();
        f.values.insert((0, 0), 4096);
        f.objects[0].symbols[0].offset = 1024;
        f.place = 4096;
        assert_eq!(expected, f.evaluate());
        f.debug = false;
        let (key, result) = f.evaluate();
        assert_ne!(expected.0, key);
        assert!(result.unwrap_err().contains("discarded symbol"));
    }
}

#[test]
fn function_offset_negative_addends_stay_unadjusted_and_overflows_still_fail() {
    for kind in [8, 22] {
        let mut f = Fixture::new(kind);
        f.relocation.addend = -1;
        let expected = f.evaluate();
        f.code_start(4096);
        assert_eq!(expected, f.evaluate());
        f.code.clear();
        f.relocation.addend = i64::MAX;
        let missing = f.evaluate();
        assert!(missing.1.is_err());
        f.code_start(1);
        let present = f.evaluate();
        assert_ne!(missing.0, present.0);
        assert!(present.1.is_err());
    }
}

#[test]
fn memory_coordinates_and_local_relative_comovement_prove_the_consumed_value() {
    for kind in [3, 4, 5, 11, 14, 15, 16, 17, 21, 23, 25, 27] {
        let mut before = Fixture::new(kind);
        let expected = before.evaluate();
        before.objects[0].symbols[0].offset += 16;
        before.addresses.insert((0, 0), 48);
        before.offsets.insert((0, 0), 0);
        assert_eq!(expected, before.evaluate(), "kind={kind}");
    }
    for kind in [23, 27] {
        let mut before = Fixture::new(kind);
        let expected = before.evaluate();
        before.addresses.insert((0, 0), 128);
        before.place += 64;
        assert_eq!(expected, before.evaluate(), "kind={kind}");
    }
}

#[test]
fn wrapped_coordinates_cannot_replay_a_previous_checked_addition() {
    for kind in [5, 16, 21, 23, 25, 27] {
        let mut f = Fixture::new(kind);
        f.addresses.insert((0, 0), 0);
        f.offsets.insert((0, 0), 0);
        let expected = f.evaluate();
        assert!(expected.1.is_ok());
        f.objects[0].symbols[0].offset = 5;
        f.addresses.insert((0, 0), u64::MAX);
        f.offsets.insert((0, 0), usize::MAX);
        // On 64-bit hosts the wrapped address is the same four, but the
        // checked addition must not replay the previous successful transform.
        assert_ne!(expected.0, f.evaluate().0, "kind={kind}");
    }
}
