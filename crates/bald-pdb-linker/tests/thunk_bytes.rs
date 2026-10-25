use bald_pdb_linker::thunk_symbols;
use bald_pdb_model::ImportThunk;

#[test]
fn thunk_record_preserves_non_utf8_symbol_identity() {
    let mut records = Vec::new();
    thunk_symbols(
        &mut records,
        0x8664,
        "x.dll",
        &ImportThunk {
            name: b"a\xffb".to_vec(),
            section: 1,
            offset: 16,
            size: 6,
        },
    )
    .unwrap();
    let mut at = 0;
    let mut names = Vec::new();
    while at < records.len() {
        let size = u16::from_le_bytes(records[at..at + 2].try_into().unwrap()) as usize;
        let kind = u16::from_le_bytes(records[at + 2..at + 4].try_into().unwrap());
        if kind == 0x1102 {
            let name = &records[at + 25..at + 2 + size];
            names.push(name.split(|&byte| byte == 0).next().unwrap());
        }
        at += size + 2;
    }
    assert_eq!(names, [b"a\xffb".as_slice()]);
}
