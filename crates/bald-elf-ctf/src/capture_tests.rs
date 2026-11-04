use bald_ctf_types::{Binding, Container, Dictionary, Entry, Kind, Limits, Member, Type, TypeId};
use bald_elf_replace_elf::Section;
use bald_input_storage::LinkStorage;

fn object(dynamic: bool) -> Vec<u8> {
    let container = Container {
        model: 2,
        entries: vec![Entry {
            name: b".ctf".to_vec(),
            dictionary: Dictionary {
                types: vec![
                    Type { name: b"int".to_vec(), root: true, kind: Kind::Integer { size: 4, encoding: 0x0100_0020 } },
                    Type {
                        name: b"extra".to_vec(),
                        root: true,
                        kind: Kind::Struct {
                            size: 4,
                            members: vec![Member { name: b"a".to_vec(), ty: TypeId(1), offset: 0 }],
                        },
                    },
                ],
                objects: vec![Binding { name: b"gx".to_vec(), ty: TypeId(2) }],
                ..Dictionary::default()
            },
        }],
    };
    let ctf = bald_ctf_write::write(&container, Limits::default()).unwrap();
    let count = if dynamic { 7 } else { 5 };
    let ctf_at = 64 + count * 64;
    let symbols_at = (ctf_at + ctf.len()).div_ceil(8) * 8;
    let strings_at = symbols_at + 24;
    let names_at = strings_at + 1;
    let names = b"\0.ctf\0.symtab\0.strtab\0.shstrtab\0.dynsym\0.dynstr\0";
    let dynamic_at = names_at + names.len();
    let mut data = vec![0; dynamic_at + if dynamic { 4096 } else { 0 }];
    data[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    data[16..18].copy_from_slice(&1u16.to_le_bytes());
    data[18..20].copy_from_slice(&62u16.to_le_bytes());
    data[20..24].copy_from_slice(&1u32.to_le_bytes());
    data[40..48].copy_from_slice(&64u64.to_le_bytes());
    data[52..54].copy_from_slice(&64u16.to_le_bytes());
    data[58..60].copy_from_slice(&64u16.to_le_bytes());
    data[60..62].copy_from_slice(&(count as u16).to_le_bytes());
    data[62..64].copy_from_slice(&4u16.to_le_bytes());
    let mut sections = vec![
        Section::default(),
        Section { name: 1, kind: 1, offset: ctf_at as u64, size: ctf.len() as u64, ..Section::default() },
        Section {
            name: 6,
            kind: 2,
            offset: symbols_at as u64,
            size: 24,
            link: 3,
            info: 1,
            entsize: 24,
            ..Section::default()
        },
        Section { name: 14, kind: 3, offset: strings_at as u64, size: 1, ..Section::default() },
        Section { name: 22, kind: 3, offset: names_at as u64, size: names.len() as u64, ..Section::default() },
    ];
    if dynamic {
        sections.push(Section {
            name: 32,
            kind: 11,
            offset: dynamic_at as u64,
            size: 0,
            link: 6,
            entsize: 24,
            ..Section::default()
        });
        sections.push(Section { name: 40, kind: 3, offset: dynamic_at as u64, size: 4096, ..Section::default() });
    }
    for (i, section) in sections.iter().enumerate() {
        data[64 + i * 64..128 + i * 64].copy_from_slice(&section.encode());
    }
    data[ctf_at..ctf_at + ctf.len()].copy_from_slice(&ctf);
    data[names_at..names_at + names.len()].copy_from_slice(names);
    data
}

#[test]
fn even_an_empty_dynamic_symbol_table_declines_static_context_proofs() {
    let storage = LinkStorage::new();
    let bytes = object(false);
    let plain = bald_input_parse::parse_object(&storage, "plain.o", &bytes).unwrap();
    assert!(super::merged(&[plain], true).unwrap().unwrap().labels.is_some());
    let bytes = object(true);
    let dynamic = bald_input_parse::parse_object(&storage, "dynamic.o", &bytes).unwrap();
    let smaller = Limits { max_strings: 2048, ..Limits::default() };
    let mut names_left = smaller.max_strings;
    assert!(
        super::dynamic_metadata(dynamic, smaller, &mut names_left).is_err(),
        "even an unused dynamic string table is charged against the current limit"
    );
    assert!(
        super::merged(&[dynamic], true).unwrap().unwrap().labels.is_none(),
        "a static-context proof must not bypass an unchanged source's dynamic-string budget"
    );
}
