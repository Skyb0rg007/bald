use super::order;
use bald_wasm_const_expr::global::GlobalRef;
use bald_wasm_object::object::{Chunk, Object, Symbol};

fn object(edges: &[Vec<usize>]) -> Object<'static> {
    Object {
        name: "globals.o".into(),
        defined_globals: edges.iter().map(|_| Chunk::new(&[], 0)).collect(),
        symbols: edges
            .iter()
            .enumerate()
            .map(|(i, _)| Symbol {
                kind: 2,
                flags: 0,
                index: i as u32,
                offset: 0,
                size: 0,
                alignment: 0,
                name: "g",
            })
            .collect(),
        global_refs: edges
            .iter()
            .map(|row| {
                row.iter()
                    .enumerate()
                    .map(|(i, &target)| GlobalRef {
                        start: i,
                        end: i + 1,
                        kind: 2,
                        index: target as u32,
                    })
                    .collect()
            })
            .collect(),
        ..Object::default()
    }
}

#[test]
fn stable_dependency_order_matches_recursive_model() {
    fn visit(i: usize, edges: &[Vec<usize>], seen: &mut [bool], output: &mut Vec<(usize, usize)>) {
        if seen[i] {
            return;
        }
        for &d in &edges[i] {
            visit(d, edges, seen, output);
        }
        seen[i] = true;
        output.push((0, i));
    }
    let mut state = 0x0078_324a_bc91_u64;
    for count in [0, 1, 2, 32, 128] {
        for _ in 0..64 {
            let mut edges = vec![Vec::new(); count];
            for (i, row) in edges.iter_mut().enumerate().skip(1) {
                for _ in 0..4 {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    if !state.is_multiple_of(3) {
                        row.push(state as usize % i);
                    }
                }
            }
            let mut globals: Vec<_> = (0..count).rev().map(|i| (0, i)).collect();
            let mut expected = Vec::new();
            let mut seen = vec![false; count];
            for &(_, i) in &globals {
                visit(i, &edges, &mut seen, &mut expected);
            }
            order(&[object(&edges)], &mut globals, |r| r).unwrap();
            assert_eq!(globals, expected);
            let mut sorted: Vec<_> = (0..count).map(|i| (0, i)).collect();
            order(&[object(&edges)], &mut sorted, |r| r).unwrap();
            assert_eq!(sorted, (0..count).map(|i| (0, i)).collect::<Vec<_>>());
        }
    }
}

#[test]
fn cycles_missing_globals_and_imports_preserve_diagnostics() {
    let cycle = object(&[vec![1], vec![0]]);
    let error = order(&[cycle], &mut vec![(0, 0), (0, 1)], |r| r).unwrap_err();
    assert_eq!(error.to_string(), "cyclic global initializer in globals.o");
    let missing = object(&[vec![], vec![0]]);
    let error = order(&[missing], &mut vec![(0, 1)], |r| r).unwrap_err();
    assert_eq!(
        error.to_string(),
        "global initializer references a discarded global"
    );
    let mut imported = object(&[vec![], vec![0]]);
    imported.symbols[0].flags = 0x10;
    let mut globals = vec![(0, 1)];
    order(&[imported], &mut globals, |r| r).unwrap();
    assert_eq!(globals, [(0, 1)]);
}

#[test]
fn resolved_dependencies_cross_object_boundaries() {
    let mut first = object(&[vec![], vec![0]]);
    first.symbols[0].flags = 0x10;
    let second = object(&[vec![]]);
    let mut globals = vec![(0, 1), (1, 0)];
    order(&[first, second], &mut globals, |r| {
        if r == (0, 0) { (1, 0) } else { r }
    })
    .unwrap();
    assert_eq!(globals, [(1, 0), (0, 1)]);
}
