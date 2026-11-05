use bald_wasm_load_order::load_order::{Input, Symbol, Symbols, order};

fn table(files: &[&[(usize, bool)]]) -> Symbols {
    let mut symbols = Symbols::default();
    for (file, entries) in files.iter().enumerate() {
        let mut row = symbols.start(file);
        for (index, &(id, definition)) in entries.iter().enumerate() {
            row.push(Symbol::new(id, index, definition));
        }
    }
    symbols
}

#[test]
fn extracted_bitcode_joins_before_the_later_eager_bitcode() {
    let symbols = table(&[&[(0, false)]]);
    let bitcode = table(&[&[(1, true)], &[(0, true)]]);
    let definitions: [&[usize]; 1] = [&[0]];
    let result = order(&Input {
        trace: false,
        eager: 1,
        positions: &[1],
        definitions: &definitions,
        provider: &|id| (id == 0).then_some(0),
        members: &[None],
        symbols: &symbols,
        bitcode: &bitcode,
        bitcode_positions: &[(1, 1)],
        bitcode_members: &[Some(1)],
        selected_for: &[Some(0)],
        roots: &[],
        generated: &[],
        active: &[true],
        names: 2,
        libraries: &[],
    });
    assert_eq!(result.bitcode_parse, [1, 0]);
    assert_eq!(result.file_parse, [0, 2, 1]);
}

#[test]
fn file_claims_groups_before_extracting_a_member_of_either_format() {
    let definitions: [&[usize]; 1] = [&[0, 1]];
    for bitcode_member in [false, true] {
        let (symbols, bitcode, eager, positions, bitcode_positions, members, bitcode_members, active) =
            if bitcode_member {
                (
                    table(&[&[(0, false), (1, true)]]),
                    table(&[&[(0, true), (1, true)]]),
                    1,
                    vec![0],
                    vec![],
                    vec![None],
                    vec![Some(0)],
                    vec![true],
                )
            } else {
                (
                    table(&[&[(0, true), (1, true)]]),
                    table(&[&[(0, false), (1, true)]]),
                    0,
                    vec![0],
                    vec![(0, 1)],
                    vec![Some(0)],
                    vec![None],
                    vec![true],
                )
            };
        let result = order(&Input {
            trace: false,
            eager,
            positions: &positions,
            definitions: &definitions,
            provider: &|id| (id < 2).then_some(0),
            members: &members,
            symbols: &symbols,
            bitcode: &bitcode,
            bitcode_positions: &bitcode_positions,
            bitcode_members: &bitcode_members,
            selected_for: &[Some(0)],
            roots: &[],
            generated: &[],
            active: &active,
            names: 2,
            libraries: &[],
        });
        assert_eq!(result.bitcode_parse, [0]);
        assert_eq!(result.file_parse, if bitcode_member { [0, 1] } else { [1, 0] });
        assert!(result.unreached.is_empty());
    }
}

#[test]
fn native_only_replay_keeps_no_joint_chronology_allocation() {
    let symbols = table(&[&[(0, true)]]);
    let result = order(&Input {
        trace: false,
        eager: 1,
        positions: &[],
        definitions: &[],
        provider: &|_| None,
        members: &[],
        symbols: &symbols,
        bitcode: &Symbols::default(),
        bitcode_positions: &[],
        bitcode_members: &[],
        selected_for: &[],
        roots: &[],
        generated: &[],
        active: &[true],
        names: 1,
        libraries: &[],
    });
    assert_eq!(result.parse, [0]);
    assert!(result.file_parse.is_empty());
    assert_eq!(result.file_parse.capacity(), 0);
}
