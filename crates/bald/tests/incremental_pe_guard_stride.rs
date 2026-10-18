//! Extended GFIDS rows retain their metadata while target tables grow/shrink.
use bald_test_support_incremental::{cache, checked};
use bald_test_support_pe::pe::{pe_data_directory, read_at_rva};
use std::path::Path;
use std::process::Command;
fn compile(dir: &Path, triple: &str, name: &str, source: &str, cf: bool) {
    let ext = if cf { "c" } else { "s" };
    std::fs::write(dir.join(format!("{name}.{ext}")), source).unwrap();
    let mut cmd = Command::new("clang");
    cmd.current_dir(dir).args([
        "-target",
        triple,
        if cf { "-S" } else { "-c" },
        &format!("{name}.{ext}"),
        "-o",
        &format!("{name}.{}", if cf { "s" } else { "o" }),
    ]);
    if cf {
        cmd.args([
            "-O1",
            "-ffunction-sections",
            "-fdata-sections",
            "-Xclang",
            "-cfguard",
        ]);
    }
    checked(&mut cmd);
    if cf {
        // LLVM emits @feat.00 for CFGuard itself. Set the EH-continuation bit
        // in that definition rather than redefining it in module inline asm.
        let path = dir.join(format!("{name}.s"));
        let assembly = std::fs::read_to_string(&path).unwrap();
        let mut found = false;
        let assembly: String = assembly
            .lines()
            .map(|line| {
                if line.starts_with("@feat.00 = ") || line.starts_with("\"@feat.00\" = ") {
                    found = true;
                    format!("{} = 0x4800\n", line.split(" = ").next().unwrap())
                } else {
                    format!("{line}\n")
                }
            })
            .collect();
        assert!(found, "missing compiler feature symbol");
        std::fs::write(path, assembly).unwrap();
        checked(Command::new("clang").current_dir(dir).args([
            "-target",
            triple,
            "-c",
            &format!("{name}.s"),
            "-o",
            &format!("{name}.o"),
        ]));
    }
}
fn link(dir: &Path, fresh: bool) -> String {
    checked(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(dir)
            .args([
                "--no-fork",
                "--threads=1",
                "--stats",
                "/incremental",
                "/entry:entry",
                "/subsystem:console",
                "/nodefaultlib",
                "/guard:cf",
                "/guard:ehcont",
                "/opt:noref,noicf",
                "/timestamp:0",
                "code.o",
                "config.o",
                if fresh {
                    "/out:scratch/out.exe"
                } else {
                    "/out:out.exe"
                },
            ])
            .env("BALD_CACHE", cache(dir, fresh)),
    )
}
fn rows(path: &Path, arm: bool, field: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
    let config = pe_data_directory(path, 10);
    let data = read_at_rva(path, config.0 as u64, config.1 as usize);
    let word = |at| u64::from_le_bytes(data[at..at + 8].try_into().unwrap());
    let extra = (word(144) as u32 >> 28) as usize;
    let count = word(field + 8) as usize;
    let raw = read_at_rva(path, word(field) - 0x140000000, count * (4 + extra));
    let rows: Vec<_> = raw
        .chunks_exact(4 + extra)
        .map(|entry| {
            (
                u32::from_le_bytes(entry[..4].try_into().unwrap()),
                entry[4..].to_vec(),
            )
        })
        .collect();
    assert!(
        rows.windows(2).all(|pair| pair[0].0 < pair[1].0),
        "guard RVAs must be sorted and unique"
    );
    // A re-placed private target can use a different RVA. Its complete
    // constant-return body and row metadata must agree with the fresh image.
    let mut targets: Vec<_> = rows
        .into_iter()
        .map(|(rva, metadata)| {
            let bytes = read_at_rva(path, rva as u64, 4096);
            let end = if arm {
                bytes
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .position(|insn| *insn == [0xc0, 3, 0x5f, 0xd6])
                    .unwrap()
                    * 4
                    + 4
            } else {
                bytes.iter().position(|&byte| byte == 0xc3).unwrap() + 1
            };
            (bytes[..end].to_vec(), metadata)
        })
        .collect();
    targets.sort();
    targets
}
fn run(triple: &str, extra: usize) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    let asm = format!(
        ".text\ncheck: ret\ndispatch: ret\n.def @feat.00; .scl 3; .type 0; .endef\n.set @feat.00,0x800\n.data\n.p2align 3\n.globl __guard_check_icall_fptr\n__guard_check_icall_fptr: .quad check\n.globl __guard_dispatch_icall_fptr\n__guard_dispatch_icall_fptr: .quad dispatch\n.section .rdata,\"dr\"\n.p2align 3\n.globl _load_config_used\n_load_config_used:\n.long 280\n.zero 108\n.quad __guard_check_icall_fptr\n.quad __guard_dispatch_icall_fptr\n.quad manual_table\n.quad __guard_fids_count\n.long {flags}\n.zero 12\n.quad __guard_iat_table\n.quad __guard_iat_count\n.quad manual_jump\n.quad __guard_longjmp_count\n.zero 72\n.quad manual_eh\n.quad __guard_eh_cont_count\n",
        flags = ((extra as u32) << 28) | 0x410500,
    );
    compile(dir, triple, "config", &asm, false);
    for (step, (value, added, grow)) in [
        (3, false, false),
        (4, false, false),
        (5, true, false),
        (6, true, true),
        (7, false, true),
        (3, false, false),
    ]
    .into_iter()
    .enumerate()
    {
        let mut table = format!(
            ".section .rdata,\"dr\"\n.globl manual_table\nmanual_table:\n.rva entry\n.byte 0\n.zero {padding}\n.rva helper\n.byte 1\n.zero {padding}\n{}\n.byte 0\n.zero {padding}\n",
            if added { ".rva other" } else { ".long 0" },
            padding = extra - 1
        );
        for name in ["manual_jump", "manual_eh"] {
            table.push_str(&format!(".section .rdata,\"dr\"\n.globl {name}\n{name}:\n.rva helper\n.zero {extra}\n{}\n.zero {extra}\n", if added { ".rva other" } else { ".long 0" }));
        }
        for name in [".gljmp$y", ".gehcont$y"] {
            table.push_str(&format!(
                ".section {name},\"dr\"\n.symidx helper\n{}",
                if added { ".symidx other\n" } else { "" }
            ));
        }
        let other = if added {
            "static int other(void){return 42;} int(*volatile gp)(void)=other;"
        } else {
            ""
        };
        let nops = if grow {
            "__asm__ __volatile__(\".rept 256\\n nop\\n.endr\");"
        } else {
            ""
        };
        compile(
            dir,
            triple,
            "code",
            &format!(
                "__asm__({table:?}); static int helper(void);int entry(void){{return {value};}} static __declspec(noinline) int helper(void){{{nops}return 41;}} int(*volatile fp)(void)=helper;{other}"
            ),
            true,
        );
        let log = link(dir, false);
        if step > 0 {
            assert!(
                log.contains("patch-link") && log.contains("pe-replace:"),
                "{triple} extra={extra} step={step}: {log}"
            );
        }
        link(dir, true);
        for field in [0x80, 0xb0, 0x108] {
            let warm = rows(&dir.join("out.exe"), triple.starts_with("aarch64"), field);
            let fresh = rows(
                &dir.join("scratch/out.exe"),
                triple.starts_with("aarch64"),
                field,
            );
            assert!(
                warm == fresh,
                "{triple} extra={extra} step={step} field={field:x}"
            );
            assert_eq!(
                warm.len(),
                usize::from(added) + if field == 0x80 { 2 } else { 1 }
            );
            if field == 0x80 {
                assert_eq!(
                    warm.iter().filter(|(_, metadata)| metadata[0] == 1).count(),
                    1,
                    "suppression metadata lost"
                );
            } else {
                assert!(
                    warm.iter()
                        .all(|(_, metadata)| metadata.iter().all(|&byte| byte == 0))
                );
            }
        }
    }
}
#[test]
fn x64_guard_entry_metadata() {
    for extra in [1, 3, 15] {
        run("x86_64-pc-windows-msvc", extra);
    }
}
#[test]
fn arm64_guard_entry_metadata() {
    for extra in [1, 3, 15] {
        run("aarch64-pc-windows-msvc", extra);
    }
}
