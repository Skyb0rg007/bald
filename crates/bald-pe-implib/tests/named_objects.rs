use bald_coff_archive::{Archive, Member};
use bald_pe_implib::{GnuExtras, gnu_import_library};
use bald_pe_write_types::ExportSymbol;

fn object(machine: u16, name: &[u8; 8]) -> Vec<u8> {
    let code = if machine == 0xaa64 {
        &[0xc0, 0x03, 0x5f, 0xd6][..]
    } else {
        &[0xc3][..]
    };
    let mut out = vec![0; 60];
    out[..2].copy_from_slice(&machine.to_le_bytes());
    out[2..4].copy_from_slice(&1u16.to_le_bytes());
    out[8..12].copy_from_slice(&(60u32 + code.len() as u32).to_le_bytes());
    out[12..16].copy_from_slice(&1u32.to_le_bytes());
    out[20..25].copy_from_slice(b".text");
    out[36..40].copy_from_slice(&(code.len() as u32).to_le_bytes());
    out[40..44].copy_from_slice(&60u32.to_le_bytes());
    out[56..60].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    out.extend_from_slice(code);
    out.extend_from_slice(name);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0x20u16.to_le_bytes());
    out.extend_from_slice(&[2, 0]);
    out.extend_from_slice(&4u32.to_le_bytes());
    out
}

#[test]
fn gnu_extra_objects_keep_names_bodies_and_index_targets() {
    for machine in [0x8664, 0x14c, 0xaa64] {
        let symbols: Vec<_> = (0..128).map(|i| format!("h{i:07x}").into_bytes()).collect();
        let bodies: Vec<_> = symbols
            .iter()
            .map(|name| object(machine, name.as_slice().try_into().unwrap()))
            .collect();
        let objects: Vec<_> = bodies
            .iter()
            .enumerate()
            .map(|(i, body)| {
                (
                    format!("directory/helper_object_{i:04}.o"),
                    body.as_slice(),
                    vec![symbols[i].clone()],
                )
            })
            .collect();
        let exports = [ExportSymbol {
            name: "run".into(),
            symbol: None,
            ordinal: 1,
            explicit_ordinal: false,
            is_data: false,
            noname: false,
            private: false,
            is_constant: false,
            forwarder: None,
            renames: None,
        }];
        let bytes = gnu_import_library(
            machine,
            b"example.dll",
            &exports,
            GnuExtras {
                objects: &objects,
                ..Default::default()
            },
        )
        .unwrap();
        let archive = Archive::parse(&bytes).unwrap();
        for (i, symbol) in symbols.iter().enumerate() {
            let (_, offset) = archive
                .index
                .iter()
                .find(|(name, _)| *name == symbol)
                .unwrap();
            let member_index = archive
                .members
                .iter()
                .position(|(at, _)| at == offset)
                .unwrap();
            assert_eq!(
                archive.names[member_index],
                format!("helper_object_{i:04}.o")
            );
            let Member::Coff(body) = &archive.members[member_index].1 else {
                panic!("object member lost");
            };
            assert_eq!(*body, bodies[i]);
        }
        let import = if machine == 0x14c {
            b"__imp__run".as_slice()
        } else {
            b"__imp_run".as_slice()
        };
        assert!(archive.index.iter().any(|(name, _)| *name == import));
    }
}
