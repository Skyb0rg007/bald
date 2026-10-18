//! Partial-link reuse follows each relocation's operands, not unrelated layout.
use std::path::Path;
use std::process::Command;

fn checked(command: &mut Command) -> String {
    let output = command.env("DEBUGINFOD_URLS", "").output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stderr).unwrap()
}
fn compile(dir: &Path, wide: bool, name: &str, source: &str) {
    std::fs::write(dir.join(format!("{name}.s")), source).unwrap();
    checked(Command::new("clang").current_dir(dir).args([
        "-target",
        if wide { "wasm64" } else { "wasm32" },
        "-c",
        &format!("{name}.s"),
        "-o",
        &format!("{name}.o"),
    ]));
}
fn link(dir: &Path, fresh: bool) -> String {
    link_order(dir, fresh, false)
}
fn link_order(dir: &Path, fresh: bool, padding_first: bool) -> String {
    checked(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(dir)
            .args([
                "--wasm",
                "--incremental",
                "--stats",
                "-r",
                if padding_first {
                    "padding.o"
                } else {
                    "target.o"
                },
                if padding_first {
                    "target.o"
                } else {
                    "padding.o"
                },
                "pointer.o",
                "-o",
                if fresh { "scratch/out" } else { "out" },
            ])
            .env(
                "BALD_CACHE",
                if fresh {
                    "0".into()
                } else {
                    dir.join("cache").into_os_string()
                },
            ),
    )
}
fn relocated(log: &str) -> usize {
    log.lines()
        .filter_map(|line| line.split(" bytes; ").nth(1))
        .filter_map(|v| v.split_whitespace().next()?.parse::<usize>().ok())
        .sum()
}
fn data_proof(wide: bool, tls: bool) {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    let word = if wide { "int64" } else { "int32" };
    let ty = if wide { "i64" } else { "i32" };
    let pointer = if tls {
        format!(
            ".functype get () -> ({ty})\n.section .text.get,\"\",@\n.globl get\nget:\n.functype get () -> ({ty})\n{ty}.const target@TLSREL\nend_function\n"
        )
    } else {
        format!(
            ".section .data.pointer,\"\",@\n.globl pointer\n.type pointer,@object\npointer:\n.{word} target\n.size pointer,{}\n",
            if wide { 8 } else { 4 }
        )
    };
    compile(dir, wide, "pointer", &pointer);
    for (step, (padding, offset)) in [(16, 0), (48, 0), (80, 16), (16, 0)]
        .into_iter()
        .enumerate()
    {
        compile(
            dir,
            wide,
            "target",
            &format!(
                ".section .{}.target,\"{}\",@\n.skip {offset}\n.globl target\n.type target,@object\ntarget:\n.int32 7\n.size target,4\n",
                if tls { "tdata" } else { "data" },
                if tls { "T" } else { "" }
            ),
        );
        compile(
            dir,
            wide,
            "padding",
            &format!(
                ".section .data.padding,\"\",@\n.globl padding\n.type padding,@object\npadding:\n.skip {padding}\n.size padding,{padding}\n"
            ),
        );
        let log = link(dir, false);
        if step == 1 || step == 3 {
            assert_eq!(
                relocated(&log),
                1,
                "wide={wide}, tls={tls}, step={step}: {log}"
            );
        } else if step == 2 {
            assert_eq!(relocated(&log), 0, "changed target must rebuild: {log}");
        }
        link(dir, true);
        assert_eq!(
            std::fs::read(dir.join("out")).unwrap(),
            std::fs::read(dir.join("scratch/out")).unwrap()
        );
    }
    let log = link(dir, false);
    assert!(log.contains("null-link:"), "{log}");
}
#[test]
fn wasm32_partial_data_ignores_its_own_address() {
    data_proof(false, false);
}
#[test]
fn wasm64_partial_data_ignores_its_own_address() {
    data_proof(true, false);
}
#[test]
fn wasm32_partial_tls_ignores_the_segment_address() {
    data_proof(false, true);
}
#[test]
fn wasm64_partial_tls_ignores_the_segment_address() {
    data_proof(true, true);
}

fn uint(bytes: &[u8], at: &mut usize) -> usize {
    let mut value = 0;
    for shift in (0..35).step_by(7) {
        let byte = bytes[*at];
        *at += 1;
        value |= usize::from(byte & 127) << shift;
        if byte < 128 {
            return value;
        }
    }
    panic!("invalid ULEB32")
}
fn local_relative_object(dir: &Path, wide: bool) {
    let path = dir.join("pointer.o");
    let mut bytes = std::fs::read(&path).unwrap();
    let mut at = 8;
    let mut changed = false;
    while at < bytes.len() {
        let kind = bytes[at];
        at += 1;
        let len = uint(&bytes, &mut at);
        let end = at + len;
        if kind == 0 {
            let len = uint(&bytes, &mut at);
            let relocations = &bytes[at..at + len] == b"reloc.DATA";
            at += len;
            if relocations {
                uint(&bytes, &mut at);
                assert_eq!(uint(&bytes, &mut at), 1);
                assert_eq!(bytes[at], if wide { 16 } else { 5 });
                bytes[at] = if wide { 27 } else { 23 };
                changed = true;
            }
        }
        at = end;
    }
    assert!(changed);
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn partial_patches_copy_fields_preserved_by_the_partial_linker() {
    for (wide, code) in [(false, false), (false, true), (true, false), (true, true)] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        std::fs::create_dir(dir.join("scratch")).unwrap();
        compile(
            dir,
            wide,
            "target",
            ".functype target () -> ()\n.globl target\ntarget:\n.functype target () -> ()\nend_function\n",
        );
        compile(
            dir,
            wide,
            "padding",
            ".section .data.padding,\"\",@\n.int32 0\n",
        );
        let bits = if wide { 64 } else { 32 };
        let source = if code {
            format!(
                ".functype target () -> ()\n.functype pointer () -> (i{bits})\n.globl pointer\npointer:\n.functype pointer () -> (i{bits})\ni{bits}.const target\nend_function\n"
            )
        } else {
            format!(
                ".functype target () -> ()\n.section .data.pointer,\"\",@\n.globl pointer\n.type pointer,@object\npointer:\n.int{bits} target\n.size pointer,{}\n",
                bits / 8
            )
        };
        compile(dir, wide, "pointer", &source);
        let original = std::fs::read(dir.join("pointer.o")).unwrap();
        let mut at = 8;
        let mut sections = Vec::new();
        let mut field = None;
        while at < original.len() {
            let kind = original[at];
            at += 1;
            let len = uint(&original, &mut at);
            let end = at + len;
            sections.push(at);
            if kind == 0 {
                let mut cursor = at;
                let len = uint(&original, &mut cursor);
                if original[cursor..cursor + len].starts_with(b"reloc.") {
                    cursor += len;
                    let target = uint(&original, &mut cursor);
                    assert_eq!(uint(&original, &mut cursor), 1);
                    assert_eq!(
                        original[cursor],
                        match (wide, code) {
                            (false, false) => 2,
                            (false, true) => 1,
                            (true, false) => 19,
                            (true, true) => 18,
                        }
                    );
                    cursor += 1;
                    field = Some(sections[target] + uint(&original, &mut cursor));
                }
            }
            at = end;
        }
        let field = field.unwrap();
        for (step, value) in [0u64, 42, 7, 0].into_iter().enumerate() {
            let mut bytes = original.clone();
            if code {
                bytes[field] = value as u8 | 0x80;
            } else {
                let width = if wide { 8 } else { 4 };
                bytes[field..field + width].copy_from_slice(&value.to_le_bytes()[..width]);
            }
            std::fs::write(dir.join("pointer.o"), bytes).unwrap();
            let log = link(dir, false);
            if step > 0 {
                assert!(log.contains("patch-link:"), "{log}");
            }
            link(dir, true);
            assert_eq!(
                std::fs::read(dir.join("out")).unwrap(),
                std::fs::read(dir.join("scratch/out")).unwrap(),
                "wide={wide}, code={code}: {log}"
            );
        }
    }
}
fn relative_proof(wide: bool) {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    compile(
        dir,
        wide,
        "pointer",
        &format!(
            ".section .data.pointer,\"\",@\n.globl pointer\n.type pointer,@object\npointer:\n.int{} target\n.size pointer,{}\n",
            if wide { 64 } else { 32 },
            if wide { 8 } else { 4 }
        ),
    );
    local_relative_object(dir, wide);
    for (step, (padding, tail)) in [(16, 0), (48, 0), (80, 16), (16, 0)]
        .into_iter()
        .enumerate()
    {
        compile(
            dir,
            wide,
            "target",
            &format!(
                ".section .data.target,\"\",@\n.globl target\n.type target,@object\ntarget:\n.int32 7\n.size target,4\n.skip {tail}\n"
            ),
        );
        compile(
            dir,
            wide,
            "padding",
            &format!(
                ".section .data.padding,\"\",@\n.globl padding\n.type padding,@object\npadding:\n.skip {padding}\n.size padding,{padding}\n"
            ),
        );
        let log = link_order(dir, false, true);
        if step == 1 || step == 3 {
            assert_eq!(relocated(&log), 1, "wide={wide}, step={step}: {log}");
        } else if step == 2 {
            assert_eq!(
                relocated(&log),
                0,
                "changed relative distance must rebuild: {log}"
            );
        }
        link_order(dir, true, true);
        assert_eq!(
            std::fs::read(dir.join("out")).unwrap(),
            std::fs::read(dir.join("scratch/out")).unwrap()
        );
    }
}
#[test]
fn wasm32_partial_local_relative_fields_survive_comovement() {
    relative_proof(false);
}
#[test]
fn wasm64_partial_local_relative_fields_survive_comovement() {
    relative_proof(true);
}
