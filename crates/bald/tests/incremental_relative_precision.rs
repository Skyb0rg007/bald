//! Reuse must follow the dependencies of a phase or relocation form.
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
fn compile(dir: &Path, triple: &str, name: &str, source: &str, c: bool) {
    let input = format!("{name}.{}", if c { "c" } else { "s" });
    std::fs::write(dir.join(&input), source).unwrap();
    checked(Command::new("clang").current_dir(dir).args([
        "-target",
        triple,
        "-O1",
        "-ffreestanding",
        "-fno-stack-protector",
        "-c",
        &input,
        "-o",
        &format!("{name}.o"),
    ]));
}
fn link(dir: &Path, args: &[&str], fresh: bool) -> String {
    checked(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(dir)
            .args(args)
            .args(["-o", if fresh { "scratch/out" } else { "out" }])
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
fn fresh_equal(dir: &Path, args: &[&str]) {
    link(dir, args, true);
    assert_eq!(
        std::fs::read(dir.join("out")).unwrap(),
        std::fs::read(dir.join("scratch/out")).unwrap()
    );
}
fn relocated(log: &str) -> usize {
    log.lines()
        .filter_map(|l| l.split(" bytes; ").nth(1))
        .filter_map(|v| v.split_whitespace().next()?.parse::<usize>().ok())
        .sum()
}
fn fixture() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("scratch")).unwrap();
    temp
}
fn pe_translation(triple: &str, arm: bool) {
    let temp = fixture();
    let dir = temp.path();
    let args = [
        "--no-fork",
        "--stats",
        "/incremental",
        "/release",
        "/timestamp:0",
        "/entry:entry",
        "/subsystem:console",
        "/nodefaultlib",
        "prefix.o",
        "edit.o",
    ];
    for step in 0..4 {
        compile(
            dir,
            triple,
            "prefix",
            &format!(".section .text$a,\"xr\"\n.space {}\n", step * 4096),
            false,
        );
        let body = if arm {
            "bl target\nret"
        } else {
            "call target\nret"
        };
        compile(
            dir,
            triple,
            "edit",
            &format!(
                ".section .text$m,\"xr\"\n.globl entry\nentry: {body}\n.section .text$n,\"xr\"\n.space {}\n.globl target\ntarget: ret\n",
                if step == 2 { 4 } else { 0 }
            ),
            false,
        );
        let log = link(dir, &args, false);
        if step == 1 || step == 3 {
            assert_eq!(relocated(&log), 1, "step={step}: {log}");
        }
        if step == 2 {
            assert_eq!(relocated(&log), 0, "{log}");
        }
        fresh_equal(dir, &args);
    }
}
#[test]
fn pe_amd64_relative_fields_survive_joint_translation() {
    pe_translation("x86_64-pc-windows-msvc", false);
}
#[test]
fn pe_i386_relative_fields_survive_joint_translation() {
    pe_translation("i686-pc-windows-msvc", false);
}
#[test]
fn pe_arm64_relative_fields_survive_joint_translation() {
    pe_translation("aarch64-pc-windows-msvc", true);
}

fn macho_symbols(arm: bool) {
    let temp = fixture();
    let dir = temp.path();
    let (triple, arch, body) = if arm {
        ("arm64-apple-macos11", "arm64", "bl _target; ret")
    } else {
        ("x86_64-apple-macos11", "x86_64", "call _target; ret")
    };
    let args = [
        "--no-fork",
        "--stats",
        "--incremental",
        "-static",
        "-arch",
        arch,
        "-e",
        "_entry",
        "-why_live",
        "_entry",
        "-no_uuid",
        "-no_adhoc_codesign",
        "-platform_version",
        "macos",
        "11",
        "11",
        "entry.o",
        "target.o",
    ];
    for step in 0..5 {
        let local = if step == 0 {
            ".set short,17"
        } else if step == 2 {
            ".set long_unused_local_name,17\n.set second_unused,29"
        } else {
            ".set long_unused_local_name,17"
        };
        compile(
            dir,
            triple,
            "entry",
            &format!(".text\n.globl _entry\n_entry: {body}\n{local}\n"),
            false,
        );
        compile(
            dir,
            triple,
            "target",
            &format!(
                ".text\n.space {}\n.globl _target\n_target: ret\n",
                if step == 3 { 16 } else { 0 }
            ),
            false,
        );
        let log = link(dir, &args, false);
        if step > 0 && step != 3 {
            assert_eq!(relocated(&log), 1, "step={step}: {log}");
        }
        if step == 3 {
            assert_eq!(relocated(&log), 0, "{log}");
        }
        fresh_equal(dir, &args);
    }
}
#[test]
fn macho_x86_atoms_ignore_symbol_table_bookkeeping() {
    macho_symbols(false);
}
#[test]
fn macho_arm64_atoms_ignore_symbol_table_bookkeeping() {
    macho_symbols(true);
}

#[test]
fn wasm_calls_ignore_unread_definition_flags() {
    let temp = fixture();
    let dir = temp.path();
    compile(
        dir,
        "wasm32",
        "entry",
        "int target(int); int fixed(int x){return target(x);}",
        true,
    );
    for step in 0..4 {
        let hidden = match step {
            1 => "__attribute__((used))",
            2 => "__attribute__((weak))",
            _ => "",
        };
        compile(
            dir,
            "wasm32",
            "target",
            &format!("{hidden} int target(int x){{return x+7;}}"),
            true,
        );
        let args = [
            "--wasm",
            "--stats",
            "--incremental",
            "--no-entry",
            "--print-gc-sections",
            "--export=fixed",
            "entry.o",
            "target.o",
        ];
        let log = link(dir, &args, false);
        if step > 0 {
            assert_eq!(relocated(&log), 1, "step={step}: {log}");
        }
        fresh_equal(dir, &args);
    }
}

fn uleb(bytes: &[u8], at: &mut usize) -> u32 {
    let mut value = 0;
    for shift in (0..35).step_by(7) {
        let b = bytes[*at];
        *at += 1;
        value |= u32::from(b & 127) << shift;
        if b & 128 == 0 {
            return value;
        }
    }
    panic!("invalid fixture ULEB");
}
fn emit(mut value: u32, bytes: &mut Vec<u8>) {
    loop {
        let b = (value & 127) as u8;
        value >>= 7;
        bytes.push(b | if value != 0 { 128 } else { 0 });
        if value == 0 {
            break;
        }
    }
}
fn blob<'a>(bytes: &'a [u8], at: &mut usize) -> &'a [u8] {
    let len = uleb(bytes, at) as usize;
    let start = *at;
    *at += len;
    &bytes[start..*at]
}
fn append_blob(bytes: &mut Vec<u8>, payload: &[u8]) {
    emit(payload.len() as u32, bytes);
    bytes.extend_from_slice(payload);
}
fn reverse_wasm_symbols(bytes: &[u8]) -> Vec<u8> {
    // Keep code/import indices and every relocation field byte unchanged;
    // only physical symbol coordinates and their relocation references move.
    let mut output = bytes[..8].to_vec();
    let mut at = 8;
    let mut count = 0;
    let mut sections = Vec::new();
    while at < bytes.len() {
        let id = bytes[at];
        at += 1;
        sections.push((id, blob(bytes, &mut at).to_vec()));
    }
    for (id, payload) in &mut sections {
        if *id != 0 {
            continue;
        }
        let mut pos = 0;
        let name = blob(payload, &mut pos);
        if name != b"linking" {
            continue;
        }
        let mut linking = Vec::new();
        append_blob(&mut linking, name);
        emit(uleb(payload, &mut pos), &mut linking);
        while pos < payload.len() {
            let kind = payload[pos];
            pos += 1;
            let sub = blob(payload, &mut pos);
            linking.push(kind);
            if kind != 8 {
                append_blob(&mut linking, sub);
                continue;
            }
            let mut cursor = 0;
            count = uleb(sub, &mut cursor);
            let mut rows = Vec::new();
            for _ in 0..count {
                let begin = cursor;
                let kind = sub[cursor];
                cursor += 1;
                assert!(matches!(kind, 0 | 2));
                let flags = uleb(sub, &mut cursor);
                uleb(sub, &mut cursor);
                if flags & 0x10 == 0 || flags & 0x40 != 0 {
                    blob(sub, &mut cursor);
                }
                rows.push(sub[begin..cursor].to_vec());
            }
            assert_eq!(cursor, sub.len());
            let mut symbols = Vec::new();
            emit(count, &mut symbols);
            for row in rows.iter().rev() {
                symbols.extend_from_slice(row);
            }
            append_blob(&mut linking, &symbols);
        }
        *payload = linking;
    }
    assert!(count >= 2);
    for (id, payload) in &mut sections {
        if *id == 0 {
            let mut pos = 0;
            let name = blob(payload, &mut pos);
            if name.starts_with(b"reloc.") {
                let mut relocs = Vec::new();
                append_blob(&mut relocs, name);
                emit(uleb(payload, &mut pos), &mut relocs);
                let n = uleb(payload, &mut pos);
                emit(n, &mut relocs);
                for _ in 0..n {
                    let kind = payload[pos];
                    pos += 1;
                    assert_eq!(kind, 0);
                    relocs.push(kind);
                    emit(uleb(payload, &mut pos), &mut relocs);
                    let old = uleb(payload, &mut pos);
                    emit(count - 1 - old, &mut relocs);
                }
                assert_eq!(pos, payload.len());
                *payload = relocs;
            }
        }
        output.push(*id);
        append_blob(&mut output, payload);
    }
    output
}
#[test]
fn wasm_calls_follow_bindings_after_physical_symbol_reordering() {
    let temp = fixture();
    let dir = temp.path();
    compile(
        dir,
        "wasm32",
        "entry",
        "int target(int); int fixed(int x){return target(x);}",
        true,
    );
    compile(
        dir,
        "wasm32",
        "target",
        "int target(int x){return x+7;}",
        true,
    );
    compile(
        dir,
        "wasm32",
        "before",
        "int before(int x){return x+11;}",
        true,
    );
    let original = std::fs::read(dir.join("entry.o")).unwrap();
    let reordered = reverse_wasm_symbols(&original);
    for step in 0..4 {
        std::fs::write(
            dir.join("entry.o"),
            if step == 0 || step == 3 {
                &original
            } else {
                &reordered
            },
        )
        .unwrap();
        let mut args = vec![
            "--wasm",
            "--stats",
            "--incremental",
            "--no-entry",
            "--print-gc-sections",
            "--export=fixed",
        ];
        if step == 2 {
            args.extend(["--export=before", "before.o"]);
        }
        args.extend(["entry.o", "target.o"]);
        let log = link(dir, &args, false);
        if step == 1 || step == 3 {
            assert_eq!(relocated(&log), 1, "step={step}: {log}");
        }
        if step == 2 {
            assert_eq!(relocated(&log), 0, "{log}");
        }
        fresh_equal(dir, &args);
    }
}

fn macho_input_address(arm: bool) {
    let temp = fixture();
    let dir = temp.path();
    let (triple, arch, body) = if arm {
        ("arm64-apple-macos11", "arm64", "bl _target; ret")
    } else {
        ("x86_64-apple-macos11", "x86_64", "call _target; ret")
    };
    let args = [
        "--no-fork",
        "--stats",
        "--incremental",
        "-static",
        "-dead_strip",
        "-arch",
        arch,
        "-e",
        "_entry",
        "-why_live",
        "_entry",
        "-no_uuid",
        "-no_adhoc_codesign",
        "-platform_version",
        "macos",
        "11",
        "11",
        "entry.o",
        "target.o",
    ];
    for step in 0..4 {
        compile(
            dir,
            triple,
            "entry",
            &format!(
                ".section __DATA,__unused\n.space {}\n.section __TEXT,__caller,regular,pure_instructions\n.globl _entry\n_entry: {body}\n",
                step * 16
            ),
            false,
        );
        compile(
            dir,
            triple,
            "target",
            &format!(
                ".text\n.space {}\n.globl _target\n_target: ret\n",
                if step == 2 { 16 } else { 0 }
            ),
            false,
        );
        let log = link(dir, &args, false);
        if step == 1 || step == 3 {
            assert_eq!(relocated(&log), 1, "step={step}: {log}");
        }
        if step == 2 {
            assert_eq!(relocated(&log), 0, "{log}");
        }
        fresh_equal(dir, &args);
    }
}
#[test]
fn macho_x86_external_calls_ignore_unused_input_addresses() {
    macho_input_address(false);
}
#[test]
fn macho_arm64_external_calls_ignore_unused_input_addresses() {
    macho_input_address(true);
}

#[test]
fn macho_x86_section_relative_fields_keep_the_input_pc() {
    let temp = fixture();
    let dir = temp.path();
    compile(
        dir,
        "x86_64-apple-macos11",
        "entry",
        ".section __DATA,__target\nLtarget: .quad 0\n.section __TEXT,__caller,regular,pure_instructions\n.globl _entry\n_entry: leaq Ltarget(%rip), %rax; ret\n",
        false,
    );
    let args = [
        "--no-fork",
        "--stats",
        "--incremental",
        "-static",
        "-arch",
        "x86_64",
        "-e",
        "_entry",
        "-why_live",
        "_entry",
        "-no_uuid",
        "-no_adhoc_codesign",
        "-platform_version",
        "macos",
        "11",
        "11",
        "entry.o",
    ];
    link(dir, &args, false);
    let before = std::fs::read(dir.join("out")).unwrap();
    // Move only the source section coordinate and its symbols. Keep the input
    // displacement and target coordinate fixed, so the input PC changes the
    // relocated instruction even though its source bytes are identical.
    let mut object = std::fs::read(dir.join("entry.o")).unwrap();
    let u32_at = |bytes: &[u8], offset: usize| {
        u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize
    };
    let u64_at = |bytes: &[u8], offset: usize| {
        u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
    };
    let mut command = 32;
    let mut ordinal = 0;
    let mut caller = 0;
    let mut symbols = None;
    for _ in 0..u32_at(&object, 16) {
        match u32_at(&object, command) {
            0x19 => {
                for n in 0..u32_at(&object, command + 64) {
                    ordinal += 1;
                    let section = command + 72 + n * 80;
                    if &object[section..section + 8] == b"__caller" {
                        caller = ordinal;
                        let address = u64_at(&object, section + 32) + 1;
                        object[section + 32..section + 40].copy_from_slice(&address.to_le_bytes());
                    }
                }
            }
            2 => symbols = Some((u32_at(&object, command + 8), u32_at(&object, command + 12))),
            _ => {}
        }
        command += u32_at(&object, command + 4);
    }
    assert_ne!(caller, 0);
    let (offset, count) = symbols.unwrap();
    for n in 0..count {
        let symbol = offset + n * 16;
        if usize::from(object[symbol + 5]) == caller {
            let value = u64_at(&object, symbol + 8) + 1;
            object[symbol + 8..symbol + 16].copy_from_slice(&value.to_le_bytes());
        }
    }
    std::fs::write(dir.join("entry.o"), object).unwrap();
    let log = link(dir, &args, false);
    assert_eq!(relocated(&log), 0, "{log}");
    fresh_equal(dir, &args);
    assert_ne!(before, std::fs::read(dir.join("out")).unwrap());
}
