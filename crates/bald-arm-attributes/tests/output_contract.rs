use bald_arm_attributes::{cpu_arch, merge_output};
use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId};
use std::process::Command;

#[test]
fn output_attributes_cover_every_input_in_both_dialects_and_byte_orders() {
    if Command::new("llvm-mc").arg("--version").output().is_err() {
        eprintln!("skipping: llvm-mc is required");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for big in [false, true] {
        let mut bytes = Vec::new();
        for (i, arch) in [2, 10].into_iter().enumerate() {
            let src = dir.path().join(format!("{i}.s"));
            let obj = src.with_extension("o");
            std::fs::write(&src, format!(".eabi_attribute 6,{arch}\n.eabi_attribute 8,1\n.text\nf{i}:bx lr\n"))
                .unwrap();
            let output = Command::new("llvm-mc")
                .args([if big { "-triple=armebv4t-none-eabi" } else { "-triple=armv4t-none-eabi" }, "-filetype=obj"])
                .arg(&src)
                .arg("-o")
                .arg(&obj)
                .output()
                .unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            bytes.push(std::fs::read(obj).unwrap());
        }
        let storage = LinkStorage::new();
        let files: Vec<FileRef<'_>> = bytes
            .iter()
            .enumerate()
            .map(|(i, bytes)| &*parse_object(&storage, if i == 0 { "v4t.o" } else { "v7.o" }, bytes).unwrap())
            .collect();
        let sections: Vec<_> = files
            .iter()
            .enumerate()
            .map(|(i, file)| InputSectionId::from_usize_unchecked(i, file.attributes_section.unwrap().get() as usize))
            .collect();
        for lld in [false, true] {
            for mut inputs in [sections.clone(), sections.iter().copied().rev().collect()] {
                let (output, summary) = merge_output(&files, &inputs, (lld, false), |_, e| panic!("{e}")).unwrap();
                assert_eq!(cpu_arch(&output, big), 10, "{lld} {big}: output must include the v7 requirement");
                assert_eq!(summary.cpu_arch, 10);
                // Combining the same inputs again must not weaken the requirements.
                inputs.extend_from_within(..);
                let (output, _) = merge_output(&files, &inputs, (lld, false), |_, e| panic!("{e}")).unwrap();
                assert_eq!(cpu_arch(&output, big), 10);
            }
        }
    }
}
