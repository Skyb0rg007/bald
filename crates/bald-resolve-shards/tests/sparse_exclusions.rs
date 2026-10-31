use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;
use bald_input_types::FileRef;
use bald_resolve_shards::{ResolvePolicy, resolve_mid, resolve_phase1};
use bald_resolve_types::Definition;
use std::process::Command;

fn object(source: &str) -> Vec<u8> {
    let root = tempfile::tempdir().unwrap();
    let input = root.path().join("input.s");
    let output = root.path().join("input.o");
    std::fs::write(&input, source).unwrap();
    let status = Command::new("clang")
        .args(["--target=x86_64-linux-gnu", "-c"])
        .arg(input)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    std::fs::read(output).unwrap()
}

#[test]
fn empty_file_shards_preserve_dense_symbol_targets() {
    let storage = LinkStorage::new();
    let names: Vec<_> = (0..24).map(|i| format!("sparse-{i}.o")).collect();
    let bytes: Vec<_> = (0..24)
        .map(|i| object(&format!(".text\n.globl sparse_{i}\nsparse_{i}: ret\n")))
        .collect();
    let empty = object(".data\n.byte 1\n");
    let mut files: Vec<FileRef<'_>> = names
        .iter()
        .zip(&bytes)
        .map(|(name, data)| &*parse_object(&storage, name, data).unwrap())
        .collect();
    files.insert(7, parse_object(&storage, "no-globals.o", &empty).unwrap());
    let phase = resolve_phase1(&storage, &files, &[], false).unwrap();
    let mid = resolve_mid(
        &storage,
        &files,
        &vec![None; files.len()],
        phase,
        ResolvePolicy {
            duplicate_warnings: None,
            relocatable: false,
            allow_multiple_def: false,
            lld_duplicates: false,
            demangle: false,
        },
    );
    assert!(mid.errors.is_empty() && mid.shard_out.iter().all(|shard| shard.errors.is_empty()));
    for i in 0..24 {
        let name = format!("sparse_{i}");
        let Definition::Section(symbol) = mid.lookup_def(name.as_bytes()).unwrap() else {
            panic!("lost {name}");
        };
        assert_eq!(symbol.file.index(), i + usize::from(i >= 7));
        let file = files[symbol.file.index()];
        assert_eq!(
            file.sym_name(&file.symbols[symbol.sym.index()]),
            name.as_bytes()
        );
    }
}

#[test]
fn excluded_definitions_keep_frontend_and_partial_policy() {
    let ordinary = object(".text\n.globl foo\nfoo: ret\n");
    let excluded = object(".section .excluded,\"axe\",@progbits\n.globl foo\nfoo: ret\n");
    for lld in [false, true] {
        for partial in [false, true] {
            for excluded_first in [false, true] {
                let storage = LinkStorage::new();
                let regular = &*parse_object(&storage, "ordinary.o", &ordinary).unwrap();
                let omitted = &*parse_object(&storage, "excluded.o", &excluded).unwrap();
                let files = if excluded_first {
                    [omitted, regular]
                } else {
                    [regular, omitted]
                };
                let phase = resolve_phase1(&storage, &files, &[], false).unwrap();
                let mid = resolve_mid(
                    &storage,
                    &files,
                    &[None, None],
                    phase,
                    ResolvePolicy {
                        duplicate_warnings: None,
                        relocatable: partial,
                        allow_multiple_def: false,
                        lld_duplicates: lld,
                        demangle: false,
                    },
                );
                assert_eq!(
                    mid.shard_out.iter().any(|shard| !shard.errors.is_empty()),
                    partial
                );
                if !partial {
                    let Definition::Section(symbol) = mid.lookup_def(b"foo").unwrap() else {
                        panic!("lost ordinary foo");
                    };
                    assert_eq!(files[symbol.file.index()].name, "ordinary.o");
                }
            }
        }
    }
}

#[test]
fn excluded_only_definition_retains_strong_discarded_demand() {
    let bytes =
        object(".data\n.quad foo\n.section .excluded,\"ae\",@progbits\n.globl foo\nfoo:.quad 7\n");
    for lld in [false, true] {
        let storage = LinkStorage::new();
        let files = [parse_object(&storage, "excluded.o", &bytes).unwrap() as FileRef<'_>];
        let phase = resolve_phase1(&storage, &files, &[], false).unwrap();
        let mid = resolve_mid(
            &storage,
            &files,
            &[None],
            phase,
            ResolvePolicy {
                duplicate_warnings: None,
                relocatable: false,
                allow_multiple_def: false,
                lld_duplicates: lld,
                demangle: false,
            },
        );
        let global = mid
            .shard_out
            .iter()
            .flat_map(|shard| &shard.globals)
            .find(|global| global.name == b"foo")
            .unwrap();
        assert!(global.lost_copy == bald_resolve_types::LostCopy::Strong);
        assert!(global.strong_reference().is_some());
        assert!(matches!(global.def, Definition::WeakUndef));
    }
}
