#![cfg(unix)]
mod support;

use bald_args_common::{Input, InputKind, NamedFilePosition, ScriptFile};
use bald_args_script_files::named::{Search, load_first};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

fn path(bytes: &[u8]) -> PathBuf {
    PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
}
fn input(kind: InputKind<'static>, mask: usize) -> Input<'static> {
    Input {
        kind,
        direct: mask & 1 != 0,
        script_applied: mask & 2 != 0,
        as_needed: mask & 4 != 0,
        copy_needed: mask & 8 != 0,
        whole_archive: mask & 16 != 0,
        weak: mask & 32 != 0,
        lazy: mask & 64 != 0,
        binary: mask & 128 != 0,
        link_static: mask & 256 != 0,
        group: mask as u32,
    }
}
type ObservedInput = (String, Vec<Vec<u8>>, Vec<bool>, u32);

fn observe(inputs: &[Input<'_>]) -> Vec<ObservedInput> {
    inputs
        .iter()
        .map(|input| {
            let (kind, names, mut flags) = match &input.kind {
                InputKind::File(name) => ("file", vec![name.as_bytes().to_vec()], vec![]),
                InputKind::NativeFile(name) => {
                    ("native", vec![name.as_os_str().as_bytes().to_vec()], vec![])
                }
                InputKind::Lib(name) => ("library", vec![name.as_bytes().to_vec()], vec![]),
                InputKind::Framework(name) => ("framework", vec![name.as_bytes().to_vec()], vec![]),
                InputKind::ScriptFile(file) => (
                    "script",
                    vec![
                        file.path.as_os_str().as_bytes().to_vec(),
                        file.registration.as_os_str().as_bytes().to_vec(),
                    ],
                    vec![file.producer, file.literal],
                ),
            };
            flags.extend([
                input.direct,
                input.script_applied,
                input.as_needed,
                input.copy_needed,
                input.whole_archive,
                input.weak,
                input.lazy,
                input.binary,
                input.link_static,
            ]);
            (kind.into(), names, flags, input.group)
        })
        .collect()
}

#[test]
fn singleton_and_general_registration_match_the_frozen_algorithm() {
    let root = tempfile::tempdir().unwrap();
    let library = root.path().join("library");
    std::fs::create_dir(&library).unwrap();
    std::fs::write(library.join("found.o"), b"opened later").unwrap();
    let dirs = vec![library];
    let kinds = vec![
        input(InputKind::File("alpha.o".into()), 117),
        input(InputKind::Lib("alpha.o".into()), 255),
        input(InputKind::NativeFile(path(b"native-\xff.o")), 192),
        input(
            InputKind::ScriptFile(Box::new(ScriptFile {
                path: "opened.o".into(),
                registration: "alpha.o".into(),
                producer: true,
                literal: false,
            })),
            369,
        ),
        input(InputKind::File("alpha.o".into()), 42),
        input(InputKind::Framework("found.o".into()), 3),
    ];
    let names = [
        vec![],
        vec![b"alpha.o".as_slice()],
        vec![b"native-\xff.o".as_slice()],
        vec![b"found.o".as_slice()],
        vec![b"missing.o".as_slice()],
        vec![b"alpha.o".as_slice(), b"alpha.o".as_slice()],
        vec![b"missing.o".as_slice(), b"alpha.o".as_slice()],
        vec![b"native-\xff.o".as_slice(), b"found.o".as_slice()],
    ];
    let mut cases = 0;
    for names in names {
        let mut script = b"SECTIONS { .text : { ".to_vec();
        if names.is_empty() {
            script.extend_from_slice(b"*(.text) ");
        }
        for name in names {
            script.push(b'"');
            script.extend_from_slice(name);
            script.extend_from_slice(b"\"(.text) ");
        }
        script.extend_from_slice(b"} }");
        let layout = bald_script::parse_linking_bytes_for(&script, None, false, false)
            .unwrap()
            .sections
            .unwrap();
        for rotation in 0..kinds.len() {
            for position in 0..=kinds.len() {
                for mode in 0..32 {
                    let mut before = kinds.clone();
                    before.rotate_left(rotation);
                    let mut after = before.clone();
                    let position = NamedFilePosition {
                        index: position,
                        as_needed: mode & 1 != 0,
                        whole_archive: mode & 2 != 0,
                        lazy: mode & 4 != 0,
                        binary: mode & 8 != 0,
                        link_static: mode & 16 != 0,
                    };
                    let (mut old_hash, mut new_hash) = (0x1234, 0x1234);
                    let old = support::load_first(
                        position,
                        &mut layout.clone(),
                        &mut before,
                        support::Search {
                            lib_dirs: &dirs,
                            sysroot: None,
                            root: None,
                        },
                        &mut old_hash,
                    );
                    let new = load_first(
                        position,
                        &mut layout.clone(),
                        &mut after,
                        Search {
                            lib_dirs: &dirs,
                            sysroot: None,
                            root: None,
                        },
                        &mut new_hash,
                    );
                    assert_eq!(
                        new.err().map(|e| e.to_string()),
                        old.err().map(|e| e.to_string())
                    );
                    assert_eq!(observe(&after), observe(&before));
                    assert_eq!(new_hash, old_hash);
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 10_752);
}
