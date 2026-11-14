//! `.gnu.hash` lookups answer as the eager `defs` map does, for every key of
//! every shared library on this host, and find nothing the map lacks.
use bald_dynamic::SharedObject;
use bald_input_storage::LinkStorage;
use std::path::PathBuf;

fn host_libraries() -> Vec<PathBuf> {
    let mut found = Vec::new();
    for directory in ["/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu", "/usr/lib/gcc/x86_64-linux-gnu/13"] {
        let Ok(entries) = std::fs::read_dir(directory) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = path.file_name().and_then(|name| name.to_str()).unwrap_or_default();
            if name.contains(".so") && path.is_file() {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

#[test]
fn hashed_lookups_match_the_eager_map() {
    let (mut libraries, mut covered, mut keys, mut ordered) = (0, 0, 0, 0);
    for path in host_libraries() {
        let storage = LinkStorage::new();
        let Ok(data) = std::fs::read(&path) else { continue };
        let data: &[u8] = storage.retain(data);
        let name = path.display().to_string();
        let Ok(dso) = SharedObject::parse_with_policy(&storage, name.clone(), name.as_bytes(), data, false, true)
        else {
            continue;
        };
        libraries += 1;
        if dso.hashed_definition(b"").is_none() {
            continue;
        }
        covered += 1;
        ordered += usize::from(dso.defs.in_symbol_order());
        // A walk yields the map's keys and records, each once, without building it.
        let walked: Vec<(&[u8], *const bald_dso_definitions::DsoSym<'_>)> =
            dso.defs.iter().map(|(&key, &symbol)| (key, std::ptr::from_ref(symbol))).collect();
        assert_eq!(walked.len(), dso.defs.len(), "{name}");
        let map = dso.defs.map();
        assert_eq!(walked.len(), map.len(), "{name}");
        for (key, symbol) in &walked {
            assert_eq!(map.get(key).map(|&found| std::ptr::from_ref(found)), Some(*symbol), "{name}: {key:?}");
        }
        for (&key, &symbol) in map {
            keys += 1;
            assert_eq!(dso.hashed_definition(key), Some(Some(dso.definition_index(symbol))), "{name}: {key:?}");
        }
        for reference in &dso.refs {
            if !dso.defs.contains_key(reference.name) {
                assert_eq!(dso.hashed_definition(reference.name), Some(None), "{name}: {:?}", reference.name);
            }
        }
    }
    eprintln!(
        "{covered} of {libraries} libraries covered by .gnu.hash, {ordered} walked in symbol order, {keys} keys checked"
    );
    if libraries > 0 {
        assert!(covered * 2 > libraries, "most host libraries should be covered");
    }
}
