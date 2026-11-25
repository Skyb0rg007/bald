use bald_wasm_const_expr::global::GlobalRef;
use bald_wasm_global_order::order;
use bald_wasm_object::object::relocations::{Narrow, Representation, Wide};
use bald_wasm_object::object::{Chunk, Object, Reloc, Symbol};
use std::cell::RefCell;

fn fixture(count: usize, width: usize, shape: usize) -> Object<'static> {
    let mut object = Object { name: "globals.o".into(), ..Object::default() };
    let mut all = Vec::new();
    for i in 0..count {
        object.symbols.push(Symbol {
            kind: 2,
            flags: 0,
            index: i as u32,
            offset: 0,
            size: 0,
            alignment: 0,
            name: "global",
        });
        let mut refs = Vec::new();
        let mut relocs = Vec::new();
        for (j, target) in (i.saturating_sub(width)..i).enumerate() {
            let start = 1 + j * 6;
            let implicit = shape == 3 && j % 2 != 0 || shape == 6;
            refs.push(GlobalRef {
                start,
                end: start + 5,
                kind: 2,
                index: if implicit { target as u32 } else { i as u32 },
            });
            if shape == 3 && j % 2 != 0 {
                continue;
            }
            let reloc = Reloc { kind: 7, offset: start + usize::from(shape == 6), index: target as u32, addend: 0 };
            if shape == 5 {
                relocs.push(Reloc { kind: 6, index: u32::MAX, ..reloc.clone() });
            }
            relocs.push(reloc.clone());
            if shape == 4 {
                relocs.push(Reloc { index: i as u32, ..reloc });
            }
        }
        if shape == 1 {
            relocs.reverse();
        }
        if shape == 2 {
            refs.reverse();
        }
        let first = all.len();
        all.extend(relocs);
        let mut chunk = Chunk::new(&[], 0);
        chunk.relocs = first..all.len();
        object.defined_globals.push(chunk);
        object.global_refs.push(refs);
    }
    object.relocations = if shape == 7 {
        Wide::finish(all)
    } else {
        Narrow::finish(
            all.iter().map(|r| Narrow::encode(r.kind, r.offset as u32, r.index, r.addend).unwrap()).collect(),
        )
    };
    object
}

/// Order `input`, returning the result, the order and each resolved index.
fn run(objects: &[Object<'_>], input: &[(usize, usize)]) -> (Result<(), String>, Vec<usize>, Vec<usize>) {
    let mut globals = input.to_vec();
    let trace = RefCell::new(Vec::new());
    let result = order(objects, &mut globals, |r| {
        trace.borrow_mut().push(r.1);
        r
    })
    .map_err(|e| e.to_string());
    (result, globals.into_iter().map(|r| r.1).collect(), trace.into_inner())
}

/// The globals the fixture's global `i` reads, in reference order. Shape 5
/// matches a type relocation first, which names no global.
fn targets(i: usize, width: usize, shape: usize) -> Vec<usize> {
    let mut targets: Vec<_> = if shape == 5 { vec![] } else { (i.saturating_sub(width)..i).collect() };
    if shape == 2 {
        targets.reverse();
    }
    targets
}

#[test]
fn relocations_and_implicit_operands_name_the_globals_ordered_first() {
    for count in [0, 1, 2, 8, 32] {
        for width in [0, 1, 4, 8, 9, 16, 64] {
            for shape in 0..8 {
                let objects = [fixture(count, width, shape)];
                let case = format!("count={count} width={width} shape={shape}");
                let resolved = |input: &[usize]| -> Vec<usize> {
                    if width == 0 { vec![] } else { input.iter().flat_map(|&i| targets(i, width, shape)).collect() }
                };
                let forward: Vec<_> = (0..count).collect();
                let refs = |order: &[usize]| order.iter().map(|&i| (0, i)).collect::<Vec<_>>();
                assert_eq!(run(&objects, &refs(&forward)), (Ok(()), forward.clone(), resolved(&forward)), "{case}");
                let reverse: Vec<_> = (0..count).rev().collect();
                let (result, ordered, trace) = run(&objects, &refs(&reverse));
                assert_eq!((result, &trace), (Ok(()), &resolved(&reverse)), "{case}");
                // Dependencies come first; otherwise the input order stays.
                let independent = width == 0 || shape == 5 || count < 2;
                assert_eq!(ordered, if independent { reverse } else { forward }, "{case}");
                let (result, ordered, _) = run(&objects, &refs(&(1..count).collect::<Vec<_>>()));
                if independent {
                    assert_eq!(result, Ok(()), "{case}");
                } else {
                    assert_eq!(result, Err("global initializer references a discarded global".into()), "{case}");
                    assert_eq!(ordered, (1..count).collect::<Vec<_>>());
                }
            }
        }
    }
}

#[test]
fn repeated_queries_take_the_first_relocation_and_self_references_are_cycles() {
    let mut object = fixture(32, 16, 4);
    for refs in &mut object.global_refs {
        for reference in refs.iter_mut() {
            reference.start = 1;
        }
    }
    // Every reference of global `i` now finds its first relocation, which
    // names global `i - 16` (or 0), not the later one naming `i` itself.
    let input: Vec<_> = (0..32).rev().map(|i| (0, i)).collect();
    let (result, ordered, _) = run(&[object], &input);
    assert_eq!(result, Ok(()));
    let mut expected = vec![0];
    for i in (1..16).rev() {
        expected.extend([i, i + 16]);
    }
    expected.push(16);
    assert_eq!(ordered, expected);
    let mut object = fixture(32, 16, 0);
    object.relocations = Wide::finish(
        (0..32)
            .flat_map(|i| (0..i.min(16)).map(move |j| Reloc { kind: 7, offset: 1 + j * 6, index: i as u32, addend: 0 }))
            .collect(),
    );
    let (result, ordered, _) = run(&[object], &input);
    assert_eq!(result, Err("cyclic global initializer in globals.o".into()));
    assert_eq!(ordered, (0..32).rev().collect::<Vec<_>>());
}

#[test]
fn irrelevant_references_do_not_require_a_global_chunk() {
    let mut object = fixture(1, 0, 0);
    object.global_refs[0].push(GlobalRef { start: 1, end: 6, kind: 2, index: 0 });
    object.global_refs.push(vec![GlobalRef { start: 1, end: 6, kind: 0, index: u32::MAX }]);
    // Global 1's reference is not a global read, so its missing chunk is
    // never consulted; global 0 reads itself.
    assert_eq!(
        run(&[object], &[(0, 0), (0, 1)]),
        (Err("cyclic global initializer in globals.o".into()), vec![0, 1], vec![0])
    );
}
