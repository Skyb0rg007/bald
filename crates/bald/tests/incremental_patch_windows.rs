//! Retained relocation windows must produce the same complete patch proofs.
use bald_test_support_incremental::{checked, compile_asm};
use std::fs;
use std::process::Command;

fn leb(bytes: &mut Vec<u8>, mut value: u64, signed: bool) {
    loop {
        let byte = (value & 127) as u8;
        value >>= 7;
        let done = value == 0 && (!signed || byte & 64 == 0);
        bytes.push(byte | if done { 0 } else { 128 });
        if done {
            break;
        }
    }
}

fn compact(bytes: &mut Vec<u8>) {
    let view = bald_elf64_view::Elf64View::parse(bytes).unwrap();
    let headers = view.section_table_bytes().as_ptr() as usize - bytes.as_ptr() as usize;
    let mut edits = Vec::new();
    for i in 0..view.section_count() {
        let section = view.section(i).unwrap();
        if section.section_type() != bald_elf_types::SHT_RELA {
            continue;
        }
        let record = &bytes[section.file_range(bytes.len()).unwrap()];
        assert_eq!(record.len(), 24);
        assert_eq!(&record[16..], &[0; 8]);
        let offset = u64::from_le_bytes(record[..8].try_into().unwrap());
        let info = u64::from_le_bytes(record[8..16].try_into().unwrap());
        let mut encoded = vec![12]; // one record, explicit zero addend
        leb(&mut encoded, (offset << 3) | 3, false);
        leb(&mut encoded, info >> 32, true);
        leb(&mut encoded, info & 0xffff_ffff, true);
        edits.push((headers + i * 64, encoded));
    }
    for (header, encoded) in edits {
        let offset = bytes.len();
        bytes.extend_from_slice(&encoded);
        bytes[header + 4..header + 8].copy_from_slice(&bald_elf_types::SHT_CREL.to_le_bytes());
        bytes[header + 24..header + 32].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[header + 32..header + 40].copy_from_slice(&(encoded.len() as u64).to_le_bytes());
        bytes[header + 56..header + 64].copy_from_slice(&1u64.to_le_bytes());
    }
}

#[test]
fn retained_windows_match_rela_and_crel_proofs_without_changing_fingerprints() {
    use bald_input_fingerprint::{
        fingerprint, fingerprint_for_cache, fingerprint_for_patch, relocation_windows,
    };
    for target in [
        "x86_64-linux-gnu",
        "aarch64-linux-gnu",
        "riscv64-linux-gnu",
        "powerpc64le-linux-gnu",
    ] {
        let temp = tempfile::tempdir().unwrap();
        compile_asm(
            temp.path(),
            target,
            "input",
            ".data\n.quad target\n.fill 64,1,9\n.section .debug_custom,\"\",@progbits\n.quad target\n.fill 32,1,7\n.section .empty,\"aw\",@progbits\n",
        );
        let mut bytes = fs::read(temp.path().join("input.o")).unwrap();
        for crel in [false, true] {
            if crel {
                compact(&mut bytes);
            }
            let normal = fingerprint(&bytes).unwrap_or_else(|| panic!("{target}, crel={crel}"));
            let cache = fingerprint_for_cache(&bytes, true, &|_| true, &[]).unwrap();
            let patch = fingerprint_for_patch(&bytes, &|_| false).unwrap();
            assert!(normal.patch_windows.is_none() && cache.patch_windows.is_none());
            assert_eq!(
                (normal.shdr_hash, normal.branch_hash, normal.aggregate_hash),
                (patch.shdr_hash, patch.branch_hash, patch.aggregate_hash)
            );
            let retained = patch.patch_windows.unwrap();
            assert_eq!(retained.len(), patch.secs.len());
            let mut relocated = 0;
            for (i, ((sec, old), windows)) in patch
                .secs
                .iter()
                .zip(&normal.secs)
                .zip(&retained)
                .enumerate()
            {
                assert_eq!((sec.sechash, sec.winhash), (old.sechash, old.winhash));
                if let Some(rela) = &sec.rela {
                    relocated += 1;
                    let expected = relocation_windows(
                        patch.arch,
                        rela.bytes(&bytes).unwrap(),
                        sec.body.len,
                        sec.alloc,
                    )
                    .unwrap();
                    assert_eq!(
                        windows
                            .view()
                            .iter()
                            .map(|w| (w.start, w.end))
                            .collect::<Vec<_>>(),
                        expected,
                        "{target}, crel={crel}, section={i}"
                    );
                } else {
                    assert!(windows.view().is_empty());
                }
            }
            assert_eq!(relocated, 2);
        }
    }
}

#[test]
fn retained_windows_patch_sampled_edits_or_rebuild_then_rearm() {
    let limit = bald_performance_policy::fast_relink::PRODUCTION.patch_count_limit();
    for inputs in [129, limit, limit + 1] {
        sampled_edits(inputs, limit);
    }
}
fn sampled_edits(input_count: usize, limit: usize) {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".text\n.globl entry\nentry: ret\n",
    );
    for (name, value) in [("base", 1), ("body", 2), ("next", 3)] {
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            name,
            &format!(".data\n.quad entry\n.fill 16384,1,{value}\n"),
        );
    }
    let inputs: Vec<_> = (0..input_count).map(|i| format!("input-{i}.o")).collect();
    fs::write(dir.join("inputs.rsp"), inputs.join("\n")).unwrap();
    let stage = |changed| {
        for (index, input) in inputs.iter().enumerate() {
            fs::copy(
                dir.join(if index < changed { "body.o" } else { "base.o" }),
                dir.join(input),
            )
            .unwrap();
        }
    };
    let link = |cold| {
        checked(
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .current_dir(dir)
                .env("BALD_CACHE", if cold { "0" } else { "cache" })
                .args([
                    "--no-fork",
                    if input_count == limit {
                        "--threads=4"
                    } else {
                        "--threads=1"
                    },
                    "--incremental",
                    "--stats",
                    "--build-id=none",
                    "-e",
                    "entry",
                    "entry.o",
                    "@inputs.rsp",
                    "-o",
                    if cold { "fresh" } else { "out" },
                ]),
        )
    };
    for count in [0, 1, 8, 9, input_count] {
        // A new recording makes all changed timestamp candidates comparable.
        for path in fs::read_dir(dir).unwrap() {
            let path = path.unwrap().path();
            if path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("cache")
            {
                fs::remove_file(path).unwrap();
            }
        }
        stage(0);
        link(false);
        stage(count);
        let log = link(false);
        let expected = if count == 0 {
            "null-link"
        } else if input_count > limit && count > 8 {
            "fast relink declined"
        } else {
            "patch-link"
        };
        assert!(log.contains(expected), "count={count}: {log}");
        let output = fs::read(dir.join("out")).unwrap();
        link(true);
        assert_eq!(
            output,
            fs::read(dir.join("fresh")).unwrap(),
            "count={count}"
        );
        assert!(link(false).contains("null-link"), "count={count}");
        fs::copy(dir.join("next.o"), dir.join(inputs.last().unwrap())).unwrap();
        let local = link(false);
        assert!(local.contains("patch-link"), "count={count}: {local}");
        let output = fs::read(dir.join("out")).unwrap();
        link(true);
        assert_eq!(output, fs::read(dir.join("fresh")).unwrap());
    }
}
