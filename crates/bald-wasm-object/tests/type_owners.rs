use bald_wasm_object::object::{
    Chunk, Object,
    relocations::{Narrow, Representation, Wide},
};

fn check<R: Representation>(functions: usize, refs: usize, order: usize, gap: usize) {
    let mut object = Object::default();
    let mut encoded = Vec::new();
    let mut plain = Vec::new();
    for i in 0..=functions {
        // A type reference outside code must never appear in the callbacks.
        let start = encoded.len();
        for _ in 0..gap {
            encoded.push(R::encode(6, 0, u32::MAX, 0).unwrap());
            plain.push((6, u32::MAX));
        }
        let mut data = Chunk::new(&[], 0);
        data.relocs = start..encoded.len();
        object.data.push(data);
        if i == functions {
            break;
        }
        let start = encoded.len();
        for j in 0..refs {
            let kind = if j % 3 == 2 { 0 } else { 6 };
            let index = [0, 1, 4096, u32::MAX][(i + j) % 4];
            encoded.push(R::encode(kind, (j * 5) as u32, index, 0).unwrap());
            plain.push((kind, index));
        }
        let mut code = Chunk::new(&[], 0);
        code.relocs = start..encoded.len();
        object.code.push(code);
    }
    match order {
        1 => object.code.reverse(),
        2 if functions != 0 => object.code.rotate_left(functions / 2),
        3 => {
            object.code.insert(0, Chunk::new(&[], 0));
            object.code.extend((0..17).map(|_| Chunk::new(&[], 0)));
        }
        _ => {}
    }
    let expected: Vec<_> = plain
        .iter()
        .enumerate()
        .filter_map(|(position, &(kind, index))| {
            (kind == 6)
                .then(|| {
                    object
                        .code
                        .iter()
                        .position(|chunk| chunk.relocs.contains(&position))
                        .map(|owner| (owner, index))
                })
                .flatten()
        })
        .collect();
    object.relocations = R::finish(encoded);
    let mut actual = Vec::new();
    object.type_relocs(|owner, index| actual.push((owner, index)));
    assert_eq!(
        actual, expected,
        "functions={functions} refs={refs} order={order}"
    );
}

#[test]
fn owner_callbacks_match_disjoint_range_model_in_both_representations() {
    for functions in [0, 1, 2, 3, 4, 17, 256] {
        for refs in [0, 1, 7, 32] {
            for order in 0..4 {
                for gap in [1, 17] {
                    check::<Narrow>(functions, refs, order, gap);
                    check::<Wide>(functions, refs, order, gap);
                }
            }
        }
    }
}
