use bald_args_common::{Input, InputKind};
use bald_input_format::{Detection, InputFormat, detect_with_remap};
use std::path::Path;

#[test]
fn remapping_precedes_serial_and_parallel_detection_and_chroot() {
    let dir = tempfile::tempdir().unwrap();
    let mut elf = [0u8; 64];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[18..20].copy_from_slice(&62u16.to_le_bytes());
    std::fs::write(dir.path().join("chosen.o"), elf).unwrap();
    let parsed = bald_args::parse(["missing.o"].into_iter())
        .unwrap()
        .continue_value()
        .unwrap();
    let input: Input<'_> = parsed.common.inputs[0].clone();
    for count in [1, 17, 160] {
        let mut inputs = vec![input.clone(); count];
        for input in &mut inputs[..count - 1] {
            input.kind = InputKind::Lib("ignored".into());
        }
        let remap = |path: &Path, position: usize| {
            (path == Path::new("missing.o") && position == count - 1)
                .then(|| Path::new("/chosen.o").to_owned())
        };
        let (detection, _, _) =
            detect_with_remap(Some(dir.path()), &inputs, &[], Some(&remap), true);
        assert!(matches!(detection, Detection::Recognized(InputFormat::Elf)));
    }
    std::fs::write(dir.path().join("missing.o"), b"contradictory text").unwrap();
    let remap = |_: &Path, position: usize| {
        assert_eq!(position, 0);
        Some(Path::new("/chosen.o").to_owned())
    };
    let inputs = [input];
    assert!(matches!(
        detect_with_remap(Some(dir.path()), &inputs, &[], Some(&remap), true).0,
        Detection::Recognized(InputFormat::Elf)
    ));
}
