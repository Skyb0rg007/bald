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
    let storage = LinkStorage::new();
    let (mut libraries, mut covered, mut keys) = (0, 0, 0);
    for path in host_libraries() {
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
        for (&key, &symbol) in &dso.defs {
            keys += 1;
            assert_eq!(dso.hashed_definition(key), Some(Some(dso.definition_index(symbol))), "{name}: {key:?}");
        }
        for reference in &dso.refs {
            if !dso.defs.contains_key(reference.name) {
                assert_eq!(dso.hashed_definition(reference.name), Some(None), "{name}: {:?}", reference.name);
            }
        }
    }
    eprintln!("{covered} of {libraries} libraries covered by .gnu.hash, {keys} keys checked");
    if libraries > 0 {
        assert!(covered * 2 > libraries, "most host libraries should be covered");
    }
}
