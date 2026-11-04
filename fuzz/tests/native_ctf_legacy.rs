use bald_ctf_read::read;
use bald_ctf_types::{Kind, Limits, TypeId};
use bald_fuzz::native_ctf_legacy::{context, exercise, symbols};
use std::path::Path;

#[test]
fn legacy_symbol_metadata_reaches_complete_merge_paths() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus/native_ctf_legacy");
    let mut count = 0;
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "ctf") {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        let symbols = symbols();
        let parsed = read(&bytes, context(&symbols), Limits::default()).unwrap();
        let dictionary = &parsed.entries[0].dictionary;
        assert_eq!(dictionary.types.len(), 2, "{}", path.display());
        assert_eq!(dictionary.objects[0].name, b"object0");
        assert_eq!(dictionary.functions[0].name, b"function0");
        assert_eq!(dictionary.variables[0].name, b"global");
        assert_eq!(dictionary.functions[0].ty, TypeId(2));
        assert_eq!(
            dictionary.types[1].kind,
            Kind::Function { returns: TypeId(1), args: vec![TypeId(1), TypeId(1)], variadic: true }
        );
        assert_eq!(exercise(&bytes), 2, "{}", path.display());
        count += 1;
    }
    assert_eq!(count, 16);
}
