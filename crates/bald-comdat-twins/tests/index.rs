use bald_comdat_twins::{debug_twin_candidate, index::TwinIndex, twins};
use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId};
use std::{fs, process::Command, thread};

#[test]
fn lazy_queries_match_eager_twins_for_mixed_groups_and_legacy_sections() {
    if Command::new("clang").arg("--version").output().is_err() {
        eprintln!("skipping: clang required for COMDAT fixtures");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let mut data = Vec::new();
    for index in 0..3 {
        let kind = if index == 0 { "note" } else { "progbits" };
        let size = if index == 1 { 16 } else { 8 };
        let alias = if index == 0 {
            ".section .gnu.linkonce.t.alias,\"ax\",@progbits\n"
        } else {
            ".section .text.alias,\"axG\",@progbits,alias,comdat\n"
        };
        let mut source = format!(
            ".section .text.sig,\"axG\",@progbits,sig,comdat\n.globl sig\nsig: ret\n\
             .section .same,\"G\",@{kind},sig,comdat\n.zero {size}\n\
             .section .debug_aux,\"G\",@progbits,sig,comdat\n.quad 42\n\
             .section .tls,\"awTG\",@progbits,sig,comdat\n.quad 7\n\
             .section .text.other_sig,\"axG\",@progbits,other_sig,comdat\n\
             .weak other_sig\nother_sig: ret\n\
             .section .debug_other,\"G\",@progbits,other_sig,comdat\n.quad 9\n\
             {alias}.weak alias\nalias: ret\n"
        );
        // Dense discarded groups must preserve the same eager/lazy answers
        // under concurrent queries, including mismatched member sizes.
        for member in 0..64 {
            source.push_str(&format!(
                ".section .debug_dense_{member},\"G\",@progbits,sig,comdat\n.zero {size}\n"
            ));
        }
        let input = temp.path().join(format!("{index}.s"));
        let output = temp.path().join(format!("{index}.o"));
        fs::write(&input, source).unwrap();
        let run = Command::new("clang")
            .args(["--target=x86_64-linux-gnu", "-x", "assembler", "-c", "-o"])
            .arg(&output)
            .arg(&input)
            .output()
            .unwrap();
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
        data.push(fs::read(output).unwrap());
    }
    for collisions in [false, true] {
        let storage = LinkStorage::new();
        let objects: Vec<FileRef<'_>> = data
            .iter()
            .map(|bytes| {
                let object = parse_object(&storage, "fixture", bytes).unwrap();
                if collisions {
                    // Force bucket collisions while retaining distinct signature
                    // lengths. Both groups have wanted, surviving first copies.
                    let groups = storage.with_arena(|arena| arena.copy_slice(object.comdat_groups));
                    for group in groups.iter_mut() {
                        group.confirm = 0;
                    }
                    object.comdat_groups = groups;
                }
                &*object
            })
            .collect();
        check_index(&objects);
    }
}

fn check_index(objects: &[FileRef<'_>]) {
    for lld in [false, true] {
        let wanted = |object: FileRef<'_>, section: usize| {
            let header = &object.sections[section];
            debug_twin_candidate(lld, header.sh_type, header.sh_flags)
        };
        let dropped = |file, _| file != 0;
        let eager = twins(lld, objects, wanted, dropped);
        assert!(!eager.is_empty());
        let lazy = TwinIndex::new(objects, lld, dropped);
        assert!(
            lazy.is_empty(),
            "construction must not materialize file maps"
        );
        thread::scope(|scope| {
            for lane in 0..4 {
                let eager = &eager;
                let lazy = &lazy;
                scope.spawn(move || {
                    for offset in 0..objects.len() {
                        let file = (lane + offset) % objects.len();
                        for section in 0..objects[file].sections.len() {
                            let key = InputSectionId::from_usize_unchecked(file, section);
                            assert_eq!(lazy.get(&key), eager.get(&key), "{key:?}, lld={lld}");
                        }
                    }
                });
            }
        });
        assert_eq!(lazy.len(), eager.len());
    }
}
#[test]
fn gnu_group_symbol_attributes_and_linkonce_names() {
    let temp = tempfile::tempdir().unwrap();
    for (section, expected) in [
        (".text.f,\"axG\",@progbits,f,comdat", false),
        (".gnu.linkonce.t.f,\"ax\",@progbits", true),
    ] {
        for change in [
            ".hidden f",
            ".type f,@function",
            ".local label",
            ".weak label",
            "rename",
            "",
        ] {
            let mut bytes = Vec::new();
            for index in 0..2 {
                let extra = if index == 1 { change } else { "" };
                let binding = if extra.ends_with("label") {
                    ""
                } else {
                    ".globl label"
                };
                let mut source = format!(
                    ".section {section}\n.globl f\n{binding}\nf: nop\nlabel: ret\n{extra}\n"
                );
                if extra == "rename" {
                    source = source.replace("label", "other").replace("rename", "");
                }
                let input = temp.path().join(format!("{index}.s"));
                let output = temp.path().join(format!("{index}.o"));
                fs::write(&input, source).unwrap();
                assert!(
                    Command::new("clang")
                        .args(["--target=x86_64-linux-gnu", "-c"])
                        .arg(&input)
                        .arg("-o")
                        .arg(&output)
                        .status()
                        .unwrap()
                        .success()
                );
                bytes.push(fs::read(output).unwrap());
            }
            let storage = LinkStorage::new();
            let files: Vec<FileRef<'_>> = bytes
                .iter()
                .map(|data| &*parse_object(&storage, "test", data).unwrap())
                .collect();
            let section = files[1]
                .sections
                .iter()
                .position(|s| {
                    files[1].section_name(s).starts_with(b".text.f")
                        || files[1].section_name(s).starts_with(b".gnu.linkonce.")
                })
                .unwrap();
            let twins = TwinIndex::new(&files, false, |file, _| file == 1);
            assert_eq!(
                twins
                    .get(&InputSectionId::from_usize_unchecked(1, section))
                    .is_some(),
                expected || change.is_empty(),
                "{section} {change}"
            );
        }
    }
}
