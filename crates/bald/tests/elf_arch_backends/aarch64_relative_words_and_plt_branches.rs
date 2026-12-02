use bald_test_support_lld::{Flavor, reference_lld};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::{read_at_va, readelf_stdout, sym_addr};

struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Option<Self> {
        let t = Self { dir: tempfile::tempdir().unwrap() };
        let file = t.dir.path().join("probe.s");
        std::fs::write(&file, ".text\nret\n").unwrap();
        let clang = Command::new("clang")
            .args(["-target", "aarch64-linux-gnu", "-c"])
            .arg(file)
            .arg("-o")
            .arg(t.dir.path().join("probe.o"))
            .output()
            .is_ok_and(|out| out.status.success());
        if clang {
            Some(t)
        } else {
            eprintln!("skip: aarch64 clang unavailable");
            None
        }
    }
    fn compile(&self, name: &str, source: &str) -> PathBuf {
        bald_test_support_base::elf_tools::clang_object(
            &self.dir.path().join(format!("{name}.s")),
            source,
            &["-target", "aarch64-linux-gnu"],
        )
    }
    fn link(&self, objects: &[&Path], flags: &[&str]) -> Output {
        Command::new(bald_test_support_base::bald_bfd_executable())
            .args(["-flavor", "gnu", "--no-fork", "--threads=1", "-z", "max-page-size=4096", "-e", "_start", "-o"])
            .arg(self.dir.path().join("out.elf"))
            .args(flags)
            .args(objects)
            .output()
            .unwrap()
    }
    fn library(&self, name: &str, object: &Path) -> PathBuf {
        let file = self.dir.path().join(name);
        let out = reference_lld(Flavor::LdLld)
            .args(["-m", "aarch64linux", "-shared", "-soname", name, "-o"])
            .arg(&file)
            .arg(object)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        file
    }
}

fn dynamic_address(image: &Path, name: &str) -> u64 {
    bald_test_support_elf::elf_metadata::dynamic_symbol_address(&readelf_stdout(&["--dyn-syms", "-W"], image), name)
}

fn branch_target(image: &Path, place: u64, bits: u32) -> u64 {
    let bytes = read_at_va(image, place, 4);
    let instruction = u32::from_le_bytes(bytes.try_into().unwrap());
    let shift = if bits == 26 { 0 } else { 5 };
    let immediate = (instruction >> shift) & ((1 << bits) - 1);
    let signed = ((immediate << (32 - bits)) as i32 >> (32 - bits)) as i64;
    (place as i64 + signed * 4) as u64
}

#[test]
fn shared_branches_keep_addends_when_routed_through_the_plt() {
    let Some(t) = Fixture::new() else { return };
    for (rtype, instruction, bits) in [
        ("R_AARCH64_CALL26", "0x94000000", 26),
        ("R_AARCH64_JUMP26", "0x14000000", 26),
        ("R_AARCH64_CONDBR19", "0x54000000", 19),
        ("R_AARCH64_TSTBR14", "0x36000000", 14),
    ] {
        for addend in [-4, 0, 4, 8] {
            let object = t.compile(
                "addend",
                &format!(
                    ".section .text.start,\"ax\"\n.globl _start\n_start:\n\
                 .reloc ., {rtype}, func+({addend})\n.inst {instruction}\n\
                 .section .text.chain,\"ax\"\n.globl chain\n.hidden chain\n\
                 chain: b func+({addend})\n\
                 .section .text.routed,\"ax\"\n.globl routed\n.hidden routed\nrouted: b chain\n\
                 .section .text.func,\"ax\"\n.globl func\n.type func,@function\n\
                 func: nop\nnop\nret\n"
                ),
            );
            for mode in ["--no-branch-to-branch", "--branch-to-branch"] {
                let out = t.link(&[&object], &["-shared", mode]);
                assert!(out.status.success(), "{rtype} {addend} {mode}: {out:?}");
                let image = t.dir.path().join("out.elf");
                let plt = bald_test_support_elf::elf_metadata::section_address(&image, ".plt");
                let expected = (plt + 32).wrapping_add_signed(addend);
                for (name, bits) in [("_start", bits), ("chain", 26)] {
                    let target = branch_target(&image, sym_addr(&image, name), bits);
                    assert_eq!(target, expected, "{rtype} {addend} {mode} {name}");
                }
                let routed = branch_target(&image, sym_addr(&image, "routed"), 26);
                assert_eq!(
                    routed,
                    if mode == "--branch-to-branch" { expected } else { sym_addr(&image, "chain") },
                    "{rtype} {addend} {mode} routed"
                );
            }
        }
    }
}

#[test]
fn unresolved_weak_short_branches_fall_through() {
    let Some(t) = Fixture::new() else { return };
    for (rtype, instruction, bits) in
        [("R_AARCH64_CONDBR19", "0x54000000", 19), ("R_AARCH64_TSTBR14", "0x36000000", 14)]
    {
        let object = t.compile(
            "weak",
            &format!(
                ".text\n.globl _start\n.weak missing\n_start:\n\
             .reloc ., {rtype}, missing\n.inst {instruction}\n\
             mov w0,42\nmov x8,93\nsvc 0\n"
            ),
        );
        let out = t.link(&[&object], &[]);
        assert!(out.status.success(), "{rtype}: {out:?}");
        let image = t.dir.path().join("out.elf");
        let place = sym_addr(&image, "_start");
        assert_eq!(branch_target(&image, place, bits), place + 4);
        if bald_test_support_base::elf_tools::available("qemu-aarch64-static") {
            let run = Command::new("qemu-aarch64-static").arg(image).output().unwrap();
            assert_eq!(run.status.code(), Some(42), "{run:?}");
        }
    }
}

#[test]
fn executable_relative_words_receive_import_addresses() {
    let Some(t) = Fixture::new() else { return };
    let provider = t.compile(
        "provider",
        ".text\n.globl func\n.type func,@function\nfunc: mov w0,42\nret\n\
        .data\n.globl data\n.type data,@object\n.size data,4\ndata:.word 42\n",
    );
    let library = t.library("libprovider.so", &provider);
    for (rtype, field, width) in
        [("R_AARCH64_PREL64", ".xword 0", 8), ("R_AARCH64_PREL32", ".word 0", 4), ("R_AARCH64_PREL16", ".hword 0", 2)]
    {
        for symbol in ["func", "data"] {
            for mode in ["--no-pie", "-pie"] {
                let object = t.compile(
                    "client",
                    &format!(
                        ".text\n.globl _start\n_start: ret\n\
                    .data\n.globl field\nfield:\n.reloc ., {rtype}, {symbol}\n{field}\n"
                    ),
                );
                let out = t.link(&[&object, &library], &[mode]);
                assert!(out.status.success(), "{rtype} {symbol} {mode}: {out:?}");
                let image = t.dir.path().join("out.elf");
                let place = sym_addr(&image, "field");
                let bytes = read_at_va(&image, place, width);
                let delta = match width {
                    2 => i16::from_le_bytes(bytes.try_into().unwrap()) as i64,
                    4 => i32::from_le_bytes(bytes.try_into().unwrap()) as i64,
                    _ => i64::from_le_bytes(bytes.try_into().unwrap()),
                };
                let address = dynamic_address(&image, symbol);
                assert_ne!(address, 0);
                assert_eq!(place as i64 + delta, address as i64);
                let relocs = readelf_stdout(&["-rW"], &image);
                assert!(
                    relocs.contains(if symbol == "data" { "R_AARCH64_COPY" } else { "R_AARCH64_JUMP_SLOT" }),
                    "{relocs}"
                );
            }
        }
    }
}

#[test]
fn relative_words_refuse_preemption_and_absolute_targets_in_moving_images() {
    let Some(t) = Fixture::new() else { return };
    let absolute = t.compile("absolute", ".globl target\n.hidden target\ntarget=0x1000\n");
    for (rtype, field) in
        [("R_AARCH64_PREL64", ".xword 0"), ("R_AARCH64_PREL32", ".word 0"), ("R_AARCH64_PREL16", ".hword 0")]
    {
        for writable in [false, true] {
            let flags = if writable { "aw" } else { "a" };
            let object = t.compile(
                "self",
                &format!(
                    ".text\n.globl _start\n_start: ret\n\
                .globl target\ntarget: ret\n.section .fields,\"{flags}\",@progbits\n\
                .reloc ., {rtype}, target\n{field}\n"
                ),
            );
            let out = t.link(&[&object], &["-shared"]);
            assert!(!out.status.success());
            assert!(String::from_utf8_lossy(&out.stderr).contains("preemptible symbol"), "{out:?}");
            assert!(t.link(&[&object], &["-shared", "-Bsymbolic"]).status.success());
            let object = t.compile(
                "reference",
                &format!(
                    ".text\n.globl _start\n_start: ret\n\
                .section .fields,\"{flags}\",@progbits\n.reloc ., {rtype}, target\n{field}\n"
                ),
            );
            for mode in ["-pie", "-shared"] {
                let out = t.link(&[&object, &absolute], &[mode]);
                assert!(!out.status.success());
                assert!(String::from_utf8_lossy(&out.stderr).contains("absolute symbol `target`"), "{out:?}");
            }
        }
    }
}

#[test]
fn conditional_branches_use_the_plt_for_exports_imports_and_weak_targets() {
    let Some(t) = Fixture::new() else { return };
    let provider = t.compile("provider", ".text\n.globl func\n.type func,@function\nfunc: mov w0,42\nret\n");
    let library = t.library("libprovider.so", &provider);
    let unrelated = t.compile("unrelated", ".text\n.globl other\nother: ret\n");
    let weak_library = t.library("libweak.so", &unrelated);
    for (rtype, instruction, bits) in
        [("R_AARCH64_CONDBR19", "0x54000000", 19), ("R_AARCH64_TSTBR14", "0x36000000", 14)]
    {
        for (definition, mode, objects) in [
            (".globl func\n.type func,@function\nfunc: ret", "-shared", vec![]),
            ("", "--no-pie", vec![library.as_path()]),
            ("", "-pie", vec![library.as_path()]),
            (".weak func\n.type func,@function", "-pie", vec![weak_library.as_path()]),
        ] {
            let object = t.compile(
                "branch",
                &format!(
                    ".text\n.globl _start\n_start:\n.rept 20\n\
                .reloc ., {rtype}, func\n.inst {instruction}\n.endr\nret\n{definition}\n"
                ),
            );
            let mut files = vec![object.as_path()];
            files.extend(objects);
            let out = t.link(&files, &[mode]);
            assert!(out.status.success(), "{rtype} {mode}: {out:?}");
            let image = t.dir.path().join("out.elf");
            let place = sym_addr(&image, "_start");
            let target = branch_target(&image, place, bits);
            let sections = readelf_stdout(&["-SW"], &image);
            let plt = sections
                .lines()
                .find_map(|line| {
                    let fields: Vec<_> = line.split_whitespace().collect();
                    let name = fields.iter().position(|field| *field == ".plt")?;
                    Some((
                        u64::from_str_radix(fields[name + 2], 16).unwrap(),
                        u64::from_str_radix(fields[name + 4], 16).unwrap(),
                    ))
                })
                .unwrap_or_else(|| panic!("missing PLT for {rtype} {mode} {definition}: {sections}"));
            assert!((plt.0..plt.0 + plt.1).contains(&target), "{rtype} target {target:#x} outside {plt:?}");
            assert!(readelf_stdout(&["-rW"], &image).contains("R_AARCH64_JUMP_SLOT"));
            if definition.starts_with(".weak") {
                assert_eq!(dynamic_address(&image, "func"), 0);
            }
        }
    }
}

#[test]
fn relative_field_range_and_storage_errors_are_diagnosed() {
    let Some(t) = Fixture::new() else { return };
    for (bits, field) in [(16, ".hword 0"), (32, ".word 0")] {
        let object = t.compile(
            "range",
            &format!(
                ".text\n.globl _start\n_start: ret\n\
            .data\n.reloc ., R_AARCH64_PREL{bits}, target\n{field}\n"
            ),
        );
        let bound = 1i64 << (bits - 1);
        for delta in [-bound - 1, -bound, bound - 1, bound, 2 * bound - 1] {
            let target = format!("--defsym=target={}", 0x1_0000_0000i64 + delta);
            let out = t.link(&[&object], &["--section-start=.data=0x100000000", &target]);
            assert_eq!(out.status.success(), (-bound..bound).contains(&delta), "PREL{bits} {delta}: {out:?}");
        }
    }
    for length in 4..=8 {
        let object = t.compile(
            "short",
            &format!(
                ".text\n.globl _start\n_start: ret\n\
            .data\n.reloc ., R_AARCH64_PREL64, _start\n.zero {length}\n"
            ),
        );
        let out = t.link(&[&object], &[]);
        assert_eq!(out.status.success(), length == 8, "{length}: {out:?}");
        assert!(!String::from_utf8_lossy(&out.stderr).contains("panicked"), "{out:?}");
    }
}

#[test]
fn relative_fields_still_collect_ifunc_stubs() {
    let Some(t) = Fixture::new() else { return };
    for (rtype, field, width) in
        [("R_AARCH64_PREL16", ".hword 0", 2), ("R_AARCH64_PREL32", ".word 0", 4), ("R_AARCH64_PREL64", ".xword 0", 8)]
    {
        let obj = t.compile(
            "ifunc",
            &format!(
                ".text\n.globl _start,func\n_start:ret\n\
                .type func,@gnu_indirect_function\nfunc:adr x0,impl\nret\nimpl:ret\n\
                .data\n.globl field\nfield:\n.reloc .,{rtype},func\n{field}\n"
            ),
        );
        let out = t.link(&[&obj], &["-static"]);
        assert!(out.status.success(), "{out:?}");
        let image = t.dir.path().join("out.elf");
        let place = sym_addr(&image, "field");
        let bytes = read_at_va(&image, place, width);
        let delta = match width {
            2 => i16::from_le_bytes(bytes.try_into().unwrap()) as i64,
            4 => i32::from_le_bytes(bytes.try_into().unwrap()) as i64,
            _ => i64::from_le_bytes(bytes.try_into().unwrap()),
        };
        let target = place as i64 + delta;
        let sections = readelf_stdout(&["-SW"], &image);
        let iplt = sections.lines().find(|line| line.contains(" .iplt ")).unwrap();
        let fields: Vec<_> = iplt.split_whitespace().collect();
        let index = fields.iter().position(|field| *field == ".iplt").unwrap();
        assert_eq!(target as u64, u64::from_str_radix(fields[index + 2], 16).unwrap());
        assert!(readelf_stdout(&["-rW"], &image).contains("R_AARCH64_IRELATIVE"));
    }
}

fn qemu_available() -> bool {
    Command::new("qemu-aarch64-static").arg("--version").output().is_ok_and(|out| out.status.success())
        && Path::new("/usr/aarch64-linux-gnu/lib/ld-linux-aarch64.so.1").exists()
}

#[test]
fn relative_import_addresses_run_and_match_provider_addresses() {
    if !qemu_available() {
        eprintln!("skip: AArch64 QEMU/sysroot unavailable");
        return;
    }
    let Some(t) = Fixture::new() else { return };
    let provider = t.compile(
        "provider",
        ".text\n.globl func,func_addr,data_addr,read_data\n.type func,@function\n\
        func:mov w0,42\nret\n.type func_addr,@function\n\
        func_addr:adrp x0,:got:func\nldr x0,[x0,:got_lo12:func]\nret\n\
        .type data_addr,@function\ndata_addr:adrp x0,:got:data\nldr x0,[x0,:got_lo12:data]\nret\n\
        .type read_data,@function\nread_data:adrp x0,:got:data\nldr x0,[x0,:got_lo12:data]\nldr w0,[x0]\nret\n\
        .data\n.globl data\n.type data,@object\n.size data,4\ndata:.word 42\n",
    );
    let library = t.library("libprovider.so", &provider);
    for (bits, field, load) in
        [(16, ".hword 0", "ldrsh x20,[x19]"), (32, ".word 0", "ldrsw x20,[x19]"), (64, ".xword 0", "ldr x20,[x19]")]
    {
        for symbol in ["func", "data"] {
            let check = if symbol == "func" {
                "blr x20\ncmp w0,42\nb.ne fail\nbl func_addr\ncmp x0,x20\nb.ne fail\n"
            } else {
                "ldr w0,[x20]\ncmp w0,42\nb.ne fail\nbl data_addr\ncmp x0,x20\nb.ne fail\n\
                mov w0,43\nstr w0,[x20]\nbl read_data\ncmp w0,43\nb.ne fail\n"
            };
            let obj = t.compile(
                "runtime",
                &format!(
                    ".text\n.globl _start\n_start:adr x19,field\n{load}\nadd x20,x19,x20\n\
                    {check}mov w0,42\nb exit\nfail:mov w0,7\nexit:mov x8,93\nsvc 0\n\
                    .data\nfield:\n.reloc .,R_AARCH64_PREL{bits},{symbol}\n{field}\n"
                ),
            );
            for mode in ["--no-pie", "-pie"] {
                let out = t.link(
                    &[&obj, &library],
                    &[mode, "--dynamic-linker=/lib/ld-linux-aarch64.so.1", "-rpath", t.dir.path().to_str().unwrap()],
                );
                assert!(out.status.success(), "{bits} {symbol} {mode}: {out:?}");
                let run = Command::new("qemu-aarch64-static")
                    .args(["-L", "/usr/aarch64-linux-gnu"])
                    .arg(t.dir.path().join("out.elf"))
                    .output()
                    .unwrap();
                assert_eq!(run.status.code(), Some(42), "{bits} {symbol} {mode}: {run:?}");
            }
        }
    }
}

#[test]
fn conditional_branches_honor_runtime_function_replacement() {
    if !qemu_available() {
        eprintln!("skip: AArch64 QEMU/sysroot unavailable");
        return;
    }
    let Some(t) = Fixture::new() else { return };
    let replacement = t.compile("replacement", ".text\n.globl func\n.type func,@function\nfunc:mov w0,99\nret\n");
    let preload = t.library("libreplacement.so", &replacement);
    let client = t.compile("client", ".text\n.globl _start\n_start:mov w0,0\nbl caller\nmov x8,93\nsvc 0\n");
    for (rtype, instruction) in [("R_AARCH64_CONDBR19", "0x54000000"), ("R_AARCH64_TSTBR14", "0x36000000")] {
        let obj = t.compile(
            "caller",
            &format!(
                ".text\n.rept 16\n.reloc .,{rtype},.+4\n.inst {instruction}\n.endr\n\
            .globl caller,func,other,internal\n.hidden internal\n.type caller,@function\n\
            caller:stp x29,x30,[sp,#-16]!\nbl internal\nbl other\n\
            ldp x29,x30,[sp],#16\ncmp w0,w0\n\
            .reloc .,{rtype},func\n.inst {instruction}\nmov w0,1\nret\n\
            .type func,@function\nfunc:mov w0,42\nret\n\
            .type other,@function\nother:mov w0,0\nret\n\
            .type internal,@function\ninternal:mov w0,0\nret\n"
            ),
        );
        let out = t.link(&[&obj], &["-shared", "-soname", "libcaller.so"]);
        assert!(out.status.success(), "{out:?}");
        let library = t.dir.path().join("libcaller.so");
        std::fs::rename(t.dir.path().join("out.elf"), &library).unwrap();
        let out = t.link(
            &[&client, &library],
            &["--no-pie", "--dynamic-linker=/lib/ld-linux-aarch64.so.1", "-rpath", t.dir.path().to_str().unwrap()],
        );
        assert!(out.status.success(), "{out:?}");
        for replace in [false, true] {
            let mut command = Command::new("qemu-aarch64-static");
            command.args(["-L", "/usr/aarch64-linux-gnu"]);
            if replace {
                command.args(["-E", &format!("LD_PRELOAD={}", preload.display())]);
            }
            let run = command.arg(t.dir.path().join("out.elf")).output().unwrap();
            assert_eq!(run.status.code(), Some(if replace { 99 } else { 42 }), "{rtype} {run:?}");
        }
    }
}

#[test]
fn small_pic_ifunc_slots_remain_unsigned_reachable_across_multiple_pages() {
    let Some(t) = Fixture::new() else { return };
    let mut assembly = String::from(".text\n.globl _start\n_start: adrp x0, _GLOBAL_OFFSET_TABLE_\n");
    for index in 0..1024 {
        assembly.push_str(&format!("ldr x1, [x0, :gotpage_lo15:f{index}]\n"));
    }
    assembly.push_str("ret\nimpl: ret\n");
    for index in 0..1024 {
        assembly
            .push_str(&format!(".globl f{index}\n.type f{index},@gnu_indirect_function\nf{index}: adr x0,impl\nret\n"));
    }
    for incremental in [false, true] {
        let mut source = assembly.clone();
        if incremental {
            source.push_str(".section .data.rel.ro,\"aw\",@progbits\n.zero 65536\n");
        }
        let object = t.compile("multipage_ifunc", &source);
        for binding in ["lazy", "now"] {
            let mut command = Command::new(
                std::env::var_os("CARGO_BIN_EXE_bald")
                    .unwrap_or_else(|| bald_test_support_base::bald_bfd_executable().into()),
            );
            command
                .args([
                    "-flavor",
                    "gnu",
                    "--no-fork",
                    "--threads=1",
                    "-pie",
                    "--no-relax",
                    "-z",
                    "relro",
                    "-z",
                    binding,
                    "-z",
                    "max-page-size=65536",
                ])
                .arg(&object)
                .arg("-o")
                .arg(t.dir.path().join("out.elf"))
                .env("BALD_CACHE", t.dir.path().join(format!("cache-{binding}-{incremental}")));
            if incremental {
                command.arg("--incremental");
            }
            let linked = command.output().unwrap();
            assert!(linked.status.success(), "{binding}: {}", String::from_utf8_lossy(&linked.stderr));
            let image = t.dir.path().join("out.elf");
            let anchor = sym_addr(&image, "_GLOBAL_OFFSET_TABLE_");
            let slots = bald_test_support_elf::elf_metadata::section_address(&image, ".igot");
            assert!(slots >= anchor, "resolver slots must follow their unsigned GOT anchor");
            let start = sym_addr(&image, "_start");
            let mut loaded = std::collections::BTreeSet::new();
            let loads = read_at_va(&image, start + 4, 4096);
            for &bytes in loads.as_chunks::<4>().0 {
                let instruction = u32::from_le_bytes(bytes);
                let slot = (anchor & !0xfff) + u64::from((instruction >> 10) & 0xfff) * 8;
                assert!((slots..slots + 8192).contains(&slot));
                loaded.insert(slot);
            }
            assert_eq!(loaded.len(), 1024, "each IFUNC needs a distinct resolved-address slot");
            assert!(loaded.last().unwrap() - loaded.first().unwrap() >= 4096);
        }
    }
}
