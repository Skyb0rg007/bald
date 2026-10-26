use bald_args_common::{Input, InputKind, ScriptFile};
use bald_elf_types::Arch;
use bald_input_format::{Detection, InputFormat, detect_with_elf_metadata};
use std::path::Path;

fn template() -> Input<'static> {
    bald_args::parse(["entry.o"].into_iter())
        .unwrap()
        .continue_value()
        .unwrap()
        .common
        .inputs
        .remove(0)
}
fn marker(path: &Path, producer: bool) -> InputKind<'static> {
    InputKind::ScriptFile(Box::new(ScriptFile {
        path: path.to_owned(),
        registration: "a.o".into(),
        producer,
        literal: true,
    }))
}
fn elf(class: u8, machine: u16) -> [u8; 64] {
    let mut bytes = [0; 64];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[4] = class;
    bytes[18..20].copy_from_slice(&machine.to_le_bytes());
    bytes
}

#[test]
fn pending_producers_neither_fail_nor_choose_arch_before_real_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("inputs.ld");
    let actual = dir.path().join("actual.o");
    let guessed = dir.path().join("a.o");
    std::fs::write(&script, b"INPUT(a.o)").unwrap();
    std::fs::write(&actual, elf(2, 62)).unwrap();
    for deferred in [false, true] {
        for decoy in [false, true] {
            if decoy {
                std::fs::write(&guessed, elf(1, 3)).unwrap();
            } else {
                let _ = std::fs::remove_file(&guessed);
            }
            let mut inputs = vec![template(); if deferred { 160 } else { 0 }];
            for input in &mut inputs {
                input.kind = InputKind::Lib("ignored".into());
            }
            let mut input = template();
            input.kind = InputKind::NativeFile(script.clone());
            inputs.insert(0, input.clone());
            input.kind = marker(&guessed, true);
            inputs.push(input.clone());
            input.kind = InputKind::NativeFile(actual.clone());
            inputs.push(input);
            let (detected, arch, _) = detect_with_elf_metadata(None, &inputs, &[]);
            assert!(matches!(detected, Detection::Recognized(InputFormat::Elf)));
            assert_eq!(arch, Some(Arch::X86_64));
        }
    }
}

#[test]
fn unknown_real_script_keeps_present_producer_evidence_deferred() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("inputs.ld");
    let guessed = dir.path().join("a.o");
    std::fs::write(&script, b"INPUT(a.o)").unwrap();
    std::fs::write(&guessed, elf(1, 3)).unwrap();
    let mut inputs = [template(), template()];
    inputs[0].kind = InputKind::NativeFile(script.clone());
    inputs[1].kind = marker(&guessed, true);
    let (detected, arch, _) = detect_with_elf_metadata(None, &inputs, &[]);
    assert!(matches!(detected, Detection::Unknown { path: Some(path) } if path == script));
    assert_eq!(arch, None);
}

#[test]
fn producer_only_metadata_fallback_preserves_elf32_and_defers_missing_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.o");
    let mut inputs = [template()];
    inputs[0].kind = marker(&path, true);
    assert!(matches!(
        detect_with_elf_metadata(None, &inputs, &[]).0,
        Detection::Unknown { .. }
    ));
    std::fs::write(&path, elf(1, 3)).unwrap();
    let (detected, arch, _) = detect_with_elf_metadata(None, &inputs, &[]);
    assert!(matches!(detected, Detection::Recognized(InputFormat::Elf)));
    assert_eq!(arch, Some(Arch::X86));
    std::fs::remove_file(&path).unwrap();
    for kind in [
        marker(&path, false),
        InputKind::NativeFile(path.clone()),
        InputKind::File(path.to_str().unwrap().to_owned().into()),
    ] {
        inputs[0].kind = kind;
        assert!(matches!(
            detect_with_elf_metadata(None, &inputs, &[]).0,
            Detection::Unreadable(_)
        ));
    }
}
