#[cfg(test)]
mod tests {
    use crate::type_server::{Dependency, Server};
    use crate::types;
    use bald_codeview_types::{FIRST, Space, u16_at, u32_at};
    use bald_pdb_model::{Module, put16, put32};

    fn record(kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 4];
        put16(&mut bytes, 2, kind);
        bytes.extend_from_slice(payload);
        for n in (1..=(4 - bytes.len() % 4) % 4).rev() {
            bytes.push(0xf0 + n as u8);
        }
        let length = (bytes.len() - 2) as u16;
        put16(&mut bytes, 0, length);
        bytes
    }

    fn fixture() -> Vec<u8> {
        let mut pointer = 0x74u32.to_le_bytes().to_vec();
        pointer.extend_from_slice(&0x1000cu32.to_le_bytes());
        let types = type_stream(&[record(0x1002, &pointer)], 5);
        let mut function = 0u32.to_le_bytes().to_vec();
        function.extend_from_slice(&FIRST.to_le_bytes());
        function.extend_from_slice(b"function\0");
        let ids = type_stream(&[record(0x1601, &function)], 6);
        let mut info = bald_pdb_model::info_stream([0xab; 16], &[]).unwrap();
        put32(&mut info, 8, 7);
        bald_pdb_msf_write::write::build_msf(&[vec![], info, types, vec![], ids]).unwrap()
    }

    fn type_stream(records: &[Vec<u8>], hash: u16) -> Vec<u8> {
        let mut packed = bald_codeview_types::Records::default();
        for record in records {
            packed.push(record).unwrap();
        }
        bald_codeview_types::stream(packed, hash).unwrap().0
    }

    fn dependency(name: &str, age: u32) -> Vec<u8> {
        let mut payload = vec![0xab; 16];
        payload.extend_from_slice(&age.to_le_bytes());
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);
        let mut out = 4u32.to_le_bytes().to_vec();
        out.extend(record(0x1515, &payload));
        out
    }

    fn module(name: String, types: &[u8]) -> Module<'_> {
        Module {
            name,
            dbi_name: None,
            types,
            symbols: vec![],
            codeview_symbols: vec![],
            symbol_names: vec![],
            inlinee_indices: vec![],
            frame_data: Vec::new(),
            old_fpo: Vec::new(),
            c13: vec![],
            c13_patches: Vec::new(),
            checksum_names: vec![],
            sources: vec![],
        }
    }

    #[test]
    fn type_server_maps_are_separate_shared_and_resolved_beside_archive() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("compiler.pdb"), fixture()).unwrap();
        let a = dependency(r"Q:\old-build\compiler.pdb", 3);
        let b = dependency(r"Q:\old-build\compiler.pdb", 7);
        let name = format!("{}(member at 0x40)", dir.path().join("input.lib").display());
        let modules = [module(name.clone(), &a), module(name, &b)];
        let merged = types::merge(&modules, None).unwrap();
        assert!(std::sync::Arc::ptr_eq(
            &merged.maps[0].records,
            &merged.maps[1].records
        ));
        assert_eq!(merged.types.len(), 1);
        assert_eq!(merged.ids.len(), 1);
        assert_eq!(merged.maps[0].remap(FIRST, Space::Type).unwrap(), FIRST);
        assert_eq!(merged.maps[0].remap(FIRST, Space::Id).unwrap(), FIRST);
        assert!(merged.maps[0].remap(FIRST + 1, Space::Type).is_err());
        assert!(merged.maps[0].remap(FIRST + 1, Space::Id).is_err());
        // Revalidation is required even when another module cached this PDB.
        let future = dependency(r"Q:\old-build\compiler.pdb", 8);
        let bad = [
            module(modules[0].name.clone(), &a),
            module(modules[0].name.clone(), &future),
        ];
        // A PDB that does not match leaves its module without types (lld-link's
        // LNK4099), and the reason.
        let merged = types::merge(&bad, None).unwrap();
        assert_eq!(merged.unusable.len(), 1);
        assert_eq!(merged.unusable[0].0, 1);
        assert!(merged.unusable[0].1.contains("age"));
        assert!(merged.maps[1].remap(FIRST, Space::Type).is_err());
        assert_eq!(merged.maps[0].remap(FIRST, Space::Type).unwrap(), FIRST);
        let wrong = Dependency {
            guid: [0xcd; 16],
            age: 1,
            name: "compiler.pdb",
        };
        assert!(wrong.validate([0xab; 16], 7).is_err());
        let no_parent = module("missing/input.obj".into(), &a);
        assert!(types::merge(&[no_parent], Some(dir.path())).is_ok());
    }

    #[test]
    fn rejects_truncated_msf_and_bad_stream_indices_without_panics() {
        let bytes = fixture();
        for end in [0, 31, 32, 55, 56, 4095, bytes.len() - 1] {
            assert!(Server::read(&bytes[..end]).is_err(), "length {end}");
        }
        for (at, value) in [
            (32, 0),
            (40, u32::MAX),
            (44, u32::MAX),
            (52, u32::MAX),
            (3 * 4096, u32::MAX),
        ] {
            let mut bad = bytes.clone();
            put32(&mut bad, at, value);
            assert!(Server::read(&bad).is_err(), "offset {at}");
        }
        let dep = dependency("compiler.pdb", 3);
        for end in 8..dep.len() - 1 {
            assert!(Dependency::parse(&dep[..end]).is_err(), "length {end}");
        }
    }

    #[test]
    fn converts_module_source_names_into_item_dependencies() {
        let mut streams = vec![
            vec![],
            bald_pdb_model::info_stream([1; 16], &[("/names".into(), 5)]).unwrap(),
            type_stream(&[], 6),
            vec![],
            vec![],
        ];
        let mut source = FIRST.to_le_bytes().to_vec();
        source.extend_from_slice(&1u32.to_le_bytes());
        source.extend_from_slice(&42u32.to_le_bytes());
        source.extend_from_slice(&3u16.to_le_bytes());
        streams[4] = type_stream(&[record(0x1607, &source)], 7);
        let mut names = vec![0; 12];
        put32(&mut names, 0, 0xeffeeffe);
        put32(&mut names, 4, 1);
        let strings = b"\0source.cpp\0";
        put32(&mut names, 8, strings.len() as u32);
        names.extend_from_slice(strings);
        streams.push(names);
        let server =
            Server::read(&bald_pdb_msf_write::write::build_msf(&streams).unwrap()).unwrap();
        assert_eq!(u16_at(&server.ids[0], 2).unwrap(), 0x1606);
        assert_eq!(u32_at(&server.ids[0], 8).unwrap(), FIRST + 1);
        assert_eq!(u32_at(&server.ids[0], 12).unwrap(), 42);
        assert_eq!(&server.ids[1][8..19], b"source.cpp\0");
    }
}
