//! Coalesced relocation proofs preserve gaps and detect compensated field edits.
use bald_input_fingerprint::fingerprint;
use bald_test_support_incremental::{checked, compile_asm};
use std::fs;
use std::process::Command;

#[test]
fn dense_field_runs_patch_the_gap_and_refuse_paired_window_edits() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".text\n.globl entry\nentry: ret\n",
    );
    for (name, gap, tail) in [("base", 7, 1), ("body", 9, 2)] {
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            name,
            &format!(
                ".data\n.rept 513\n.quad entry\n.endr\n.byte {gap}\n.quad entry\n.fill 1024,1,{tail}\n"
            ),
        );
    }
    let base = fs::read(dir.join("base.o")).unwrap();
    let view = bald_elf64_view::Elf64View::parse(&base).unwrap();
    let (index, at) = (0..view.section_count())
        .find_map(|index| {
            let section = view.section(index)?;
            (view.section_name(section)? == b".data")
                .then(|| (index, section.file_range(base.len()).unwrap().start))
        })
        .unwrap();
    let hash = fingerprint(&base).unwrap().secs[index].winhash;
    let retained = bald_input_fingerprint::fingerprint_for_patch(&base, &|_| false).unwrap();
    assert_eq!(
        retained.patch_windows.unwrap()[index]
            .view()
            .iter()
            .map(|w| (w.start, w.end))
            .collect::<Vec<_>>(),
        [(0, 4104), (4105, 4113)]
    );
    let mut gap = base.clone();
    gap[at + 4104] ^= 1;
    assert_eq!(fingerprint(&gap).unwrap().secs[index].winhash, hash);
    let mut fields = base.clone();
    fields[at + 7] ^= 128;
    fields[at + 31] ^= 128;
    assert_ne!(fingerprint(&fields).unwrap().secs[index].winhash, hash);

    let link = |cold| {
        checked(
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .current_dir(dir)
                .env("BALD_CACHE", if cold { "0" } else { "cache" })
                .args([
                    "--no-fork",
                    "--threads=1",
                    "--incremental",
                    "--stats",
                    "--build-id=none",
                    "-e",
                    "entry",
                    "entry.o",
                    "input.o",
                    "-o",
                    if cold { "fresh" } else { "out" },
                ]),
        )
    };
    fs::copy(dir.join("base.o"), dir.join("input.o")).unwrap();
    link(false);
    fs::copy(dir.join("body.o"), dir.join("input.o")).unwrap();
    let patched = link(false);
    assert!(patched.contains("patch-link"), "{patched}");
    let output = fs::read(dir.join("out")).unwrap();
    link(true);
    assert_eq!(output, fs::read(dir.join("fresh")).unwrap());
    assert!(link(false).contains("null-link"));
    let mut body = fs::read(dir.join("input.o")).unwrap();
    body[at + 7] ^= 128;
    body[at + 31] ^= 128;
    fs::write(dir.join("input.o"), body).unwrap();
    let declined = link(false);
    assert!(
        !declined.contains("patch-link") && !declined.contains("null-link"),
        "{declined}"
    );
    let output = fs::read(dir.join("out")).unwrap();
    link(true);
    assert_eq!(output, fs::read(dir.join("fresh")).unwrap());
}
