//! Extended GFIDS rows retain their metadata while target tables grow/shrink.
use bald_test_support_incremental::{cache, checked};
use bald_test_support_pe::pe::read_at_rva;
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
                let declaration = line
                    .trim_start()
                    .strip_prefix(".set")
                    .and_then(|rest| rest.trim_start().split_once(','))
                    .or_else(|| line.split_once('='));
                if let Some((name, _)) = declaration
                    && name.trim().trim_matches('"') == "@feat.00"
                {
                    found = true;
                    format!(".set {},0x4800\n", name.trim())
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
    link_flags(dir, fresh, &["/safeseh:no", "/guard:cf", "/guard:ehcont"])
}
fn link_flags(dir: &Path, fresh: bool, flags: &[&str]) -> String {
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
            .args(flags)
            .env("BALD_CACHE", cache(dir, fresh)),
    )
}
fn rows(path: &Path, triple: &str, field: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
    let pe32 = triple.starts_with("i686");
    let field = if pe32 {
        match field {
            0x40 => 0x40,
            0x80 => 0x50,
            0xb0 => 0x70,
            0x108 => 0xa4,
            _ => unreachable!(),
        }
    } else {
        field
    };
    let file = std::fs::read(path).unwrap();
    let read32 = |at| u32::from_le_bytes(file[at..at + 4].try_into().unwrap());
    let optional = read32(0x3c) as usize + 24;
    let directory = optional + if pe32 { 96 } else { 112 } + 10 * 8;
    let config = (read32(directory), read32(directory + 4));
    let data = read_at_rva(path, config.0 as u64, config.1 as usize);
    let width = if pe32 { 4 } else { 8 };
    let word = |at| {
        if pe32 {
            u64::from(u32::from_le_bytes(data[at..at + 4].try_into().unwrap()))
        } else {
            u64::from_le_bytes(data[at..at + 8].try_into().unwrap())
        }
    };
    let extra = if pe32 && field == 0x40 {
        0
    } else {
        (word(if pe32 { 0x58 } else { 0x90 }) as u32 >> 28) as usize
    };
    let count = word(field + width) as usize;
    let base = if pe32 { 0x400000 } else { 0x140000000 };
    let raw = read_at_rva(path, word(field) - base, count * (4 + extra));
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
        "guard RVAs must be sorted and unique: {path:?} field={field:x} extra={extra} rows={rows:x?}"
    );
    // A re-placed private target can use a different RVA. Its complete
    // constant-return body and row metadata must agree with the fresh image.
    let mut targets: Vec<_> = rows
        .into_iter()
        .map(|(rva, metadata)| {
            let bytes = read_at_rva(path, rva as u64, 4096);
            let end = if triple.starts_with("aarch64") {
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
    let pe32 = triple.starts_with("i686");
    let flags = ((extra as u32) << 28) | 0x410500;
    let asm = if pe32 {
        format!(
            ".text\ncheck: ret\ndispatch: ret\n.def @feat.00; .scl 3; .type 0; .endef\n.set @feat.00,0x800\n.section .rdata,\"dr\"\n.p2align 2\n.globl __load_config_used\n__load_config_used:\n.long 172\n.zero 68\n.long check\n.long dispatch\n.long manual_table\n.long ___guard_fids_count\n.long {flags}\n.zero 12\n.long ___guard_iat_table\n.long ___guard_iat_count\n.long manual_jump\n.long ___guard_longjmp_count\n.zero 44\n.long manual_eh\n.long ___guard_eh_cont_count\n"
        )
    } else {
        format!(
            ".text\ncheck: ret\ndispatch: ret\n.def @feat.00; .scl 3; .type 0; .endef\n.set @feat.00,0x800\n.data\n.p2align 3\n.globl __guard_check_icall_fptr\n__guard_check_icall_fptr: .quad check\n.globl __guard_dispatch_icall_fptr\n__guard_dispatch_icall_fptr: .quad dispatch\n.section .rdata,\"dr\"\n.p2align 3\n.globl _load_config_used\n_load_config_used:\n.long 280\n.zero 108\n.quad __guard_check_icall_fptr\n.quad __guard_dispatch_icall_fptr\n.quad manual_table\n.quad __guard_fids_count\n.long {flags}\n.zero 12\n.quad __guard_iat_table\n.quad __guard_iat_count\n.quad manual_jump\n.quad __guard_longjmp_count\n.zero 72\n.quad manual_eh\n.quad __guard_eh_cont_count\n",
        )
    };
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
        let metadata = |byte| {
            if extra == 0 {
                String::new()
            } else {
                format!(".byte {byte}\n.zero {}\n", extra - 1)
            }
        };
        let mut table = format!(
            ".section .rdata,\"dr\"\n.globl manual_table\nmanual_table:\n.rva entry\n{zero}.rva helper\n{suppressed}{}\n{zero}",
            if added { ".rva other" } else { ".long 0" },
            zero = metadata(0),
            suppressed = metadata(1),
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
        if pe32 {
            for name in ["entry", "helper", "other"] {
                table = table.replace(&format!(".rva {name}"), &format!(".rva _{name}"));
                table = table.replace(&format!(".symidx {name}"), &format!(".symidx _{name}"));
            }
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
            let warm = rows(&dir.join("out.exe"), triple, field);
            let fresh = rows(&dir.join("scratch/out.exe"), triple, field);
            assert!(
                warm == fresh,
                "{triple} extra={extra} step={step} field={field:x}"
            );
            assert_eq!(
                warm.len(),
                usize::from(added) + if field == 0x80 { 2 } else { 1 }
            );
            if field == 0x80 && extra != 0 {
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
        assert!(link(dir, false).contains("null-link:"));
    }
}
#[test]
fn x64_guard_entry_metadata() {
    for extra in [0, 1, 3, 15] {
        run("x86_64-pc-windows-msvc", extra);
    }
}
#[test]
fn arm64_guard_entry_metadata() {
    for extra in [0, 1, 3, 15] {
        run("aarch64-pc-windows-msvc", extra);
    }
}
#[test]
fn i386_guard_entry_metadata() {
    for extra in [0, 1, 3, 15] {
        run("i686-pc-windows-msvc", extra);
    }
}

#[test]
fn i386_custom_safe_seh_targets_stay_sorted() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let triple = "i686-pc-windows-msvc";
    std::fs::create_dir(dir.join("scratch")).unwrap();
    let features = ".def @feat.00; .scl 3; .type 0; .endef\n.set @feat.00,1\n";
    compile(
        dir,
        triple,
        "config",
        &format!(
            "{features}.section .rdata,\"dr\"\n.p2align 2\n.globl __load_config_used\n__load_config_used:\n.long 72\n.zero 60\n.long manual_table\n.long ___safe_se_handler_count\n.text\n.globl _anchor\n_anchor: ret\n.space 65536\n"
        ),
        false,
    );
    for (step, (added, grow)) in [
        (false, false),
        (true, false),
        (true, true),
        (false, true),
        (false, false),
    ]
    .into_iter()
    .enumerate()
    {
        let mut source = format!(
            "{features}.section .text$e,\"xr\"\n.globl _entry\n_entry: mov $42,%eax; ret\n.section .text$h,\"xr\"\n.def _helper; .scl 3; .type 32; .endef\n_helper:\n"
        );
        if grow {
            source.push_str(".rept 256\nnop\n.endr\n");
        }
        source.push_str("mov $41,%eax; ret\n");
        if added {
            source.push_str(".section .text$o,\"xr\"\n.def _other; .scl 3; .type 32; .endef\n_other: mov $43,%eax; ret\n");
        }
        source.push_str(".section .sxdata,\"dr\"\n.symidx _helper\n");
        if added {
            source.push_str(".symidx _other\n");
        }
        source
            .push_str(".section .rdata,\"dr\"\n.globl manual_table\nmanual_table:\n.rva _helper\n");
        source.push_str(if added { ".rva _other\n" } else { ".long 0\n" });
        compile(dir, triple, "code", &source, false);
        let log = link_flags(dir, false, &["/safeseh"]);
        if step > 0 {
            assert!(log.contains("patch-link:"), "{log}");
        }
        link_flags(dir, true, &["/safeseh"]);
        let warm = rows(&dir.join("out.exe"), triple, 0x40);
        assert_eq!(warm, rows(&dir.join("scratch/out.exe"), triple, 0x40));
        assert_eq!(warm.len(), 1 + usize::from(added));
        assert!(link_flags(dir, false, &["/safeseh"]).contains("null-link:"));
    }
}
