use bald_coff_archive::{Archive, Member};
use bald_coff_types::IMAGE_FILE_MACHINE_AMD64;
use bald_pe_implib::{GnuExtras, gnu_import_library};
use bald_pe_write_types::ExportSymbol;
use std::collections::BTreeMap;

fn symbol(name: &str, ordinal: u16) -> ExportSymbol {
    ExportSymbol {
        name: name.into(),
        symbol: None,
        ordinal,
        explicit_ordinal: true,
        is_data: false,
        noname: false,
        private: false,
        is_constant: false,
        forwarder: None,
        renames: None,
    }
}

#[test]
fn gnu_hints_index_named_exports_including_private_but_excluding_noname() {
    let mut private = symbol("a", 9);
    private.private = true;
    let mut ordinal = symbol("b", 17);
    ordinal.noname = true;
    let named = symbol("c", 40);
    for exports in [vec![named.clone(), ordinal.clone(), private.clone()], vec![private, ordinal, named]] {
        let bytes = gnu_import_library(IMAGE_FILE_MACHINE_AMD64, b"hints.dll", &exports, GnuExtras::default()).unwrap();
        let archive = Archive::parse(&bytes).unwrap();
        let mut hints = BTreeMap::new();
        for (_, member) in &archive.members {
            let Member::Coff(object) = member else { continue };
            let count = u16::from_le_bytes(object[2..4].try_into().unwrap()) as usize;
            for header in object[20..20 + count * 40].as_chunks::<40>().0 {
                if &header[..8] != b".idata$6" {
                    continue;
                }
                let offset = u32::from_le_bytes(header[20..24].try_into().unwrap()) as usize;
                let hint = u16::from_le_bytes(object[offset..offset + 2].try_into().unwrap());
                let name = &object[offset + 2..];
                let name = &name[..name.iter().position(|&byte| byte == 0).unwrap()];
                hints.insert(name.to_vec(), hint);
            }
        }
        assert_eq!(hints, BTreeMap::from([(b"b".to_vec(), 0), (b"c".to_vec(), 1)]));
    }
}
