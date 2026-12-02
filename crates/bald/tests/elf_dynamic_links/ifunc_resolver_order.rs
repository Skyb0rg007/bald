use bald_test_support_base::bald_bfd_executable;
use std::path::Path;
use std::process::Command;
fn output(command: &mut Command) -> String {
    let out = command.output().unwrap();
    assert!(out.status.success(), "{command:?} {:?}: {}", out.status, String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}
fn object(dir: &Path, target: &str, name: &str, source: &str) -> std::path::PathBuf {
    let src = dir.join(format!("{name}.c"));
    let obj = dir.join(format!("{name}.o"));
    std::fs::write(&src, source).unwrap();
    output(Command::new("clang").args(["-target", target, "-fPIC", "-O0", "-c"]).arg(src).arg("-o").arg(&obj));
    obj
}
#[test]
#[cfg(target_os = "linux")]
fn ifunc_binding_aliases_and_slot_order() {
    for target in ["x86_64-linux-gnu", "aarch64-linux-gnu", "riscv64-linux-gnu"] {
        let dir = tempfile::tempdir().unwrap();
        let obj = object(
            dir.path(),
            target,
            "defs",
            "extern int imported(void);\nstatic int impl(void){return 7;}\nstatic void *rg(void){return impl;}\nint g(void) __attribute__((ifunc(\"rg\")));\nstatic void *rf(void){return g()==7 ? impl : 0;}\nint f(void) __attribute__((ifunc(\"rf\")));\nint use(void){return f()+g()+imported();}\n",
        );
        for lld in [false, true] {
            let exe = dir.path().join("out.so");
            let linker = dir.path().join(if lld { "ld.lld" } else { "ld" });
            bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), &linker).unwrap();
            let mut cmd = Command::new(linker);
            cmd.args(["--no-fork", "-shared", "-z", "now", "-o"]).arg(&exe).arg(&obj);
            output(&mut cmd);
            let relocs = output(Command::new("readelf").args(["-rW"]).arg(&exe));
            let slots: Vec<_> = relocs.lines().filter(|line| line.contains("JUMP_SLOT")).collect();
            if !lld && target != "x86_64-linux-gnu" {
                let imported = slots.iter().position(|l| l.contains(" imported ")).unwrap();
                for name in [" f ", " g "] {
                    assert!(slots.iter().position(|l| l.contains(name)).unwrap() > imported, "{target}: {relocs}");
                }
            }
        }
        if target == "x86_64-linux-gnu" {
            continue;
        }
        let protected = object(
            dir.path(),
            target,
            "protected",
            "static int impl(void){return 7;} static void *r(void){return impl;} int p(void) __attribute__((ifunc(\"r\"),visibility(\"protected\"))); void *addr(void){return p;} void *word=p;",
        );
        let exe = dir.path().join("protected.so");
        output(Command::new(bald_bfd_executable()).args(["--no-fork", "-shared", "-o"]).arg(&exe).arg(protected));
        let syms = output(Command::new("readelf").args(["--dyn-syms", "-W"]).arg(&exe));
        assert!(syms.lines().any(|l| l.contains("IFUNC") && l.ends_with(" p")), "{syms}");
        let relocs = output(Command::new("readelf").args(["-rW"]).arg(&exe));
        assert!(relocs.lines().any(|l| l.contains(" p ")), "{relocs}");
        let script = dir.path().join("alias.ld");
        std::fs::write(&script, "alias = g; PROVIDE(alias2 = g);\n").unwrap();
        let uses = object(
            dir.path(),
            target,
            "uses",
            "extern int alias(void),alias2(void); void *a(void){return alias;} void *b(void){return alias2;}",
        );
        for lld in [false, true] {
            let exe = dir.path().join("alias.so");
            output(
                Command::new(bald_bfd_executable())
                    .args(["-flavor", if lld { "ld.lld" } else { "ld.bfd" }])
                    .args(["--no-fork", "-shared", "-Bsymbolic", "-o"])
                    .arg(&exe)
                    .arg(&obj)
                    .arg(&uses)
                    .arg(&script),
            );
            let syms = output(Command::new("readelf").args(["-sW"]).arg(&exe));
            let resolver = syms
                .lines()
                .find(|l| l.contains("IFUNC") && l.ends_with(" g"))
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap();
            for name in ["alias", "alias2"] {
                let alias = syms.lines().find(|l| l.contains("IFUNC") && l.ends_with(&format!(" {name}"))).unwrap();
                assert_eq!(alias.split_whitespace().nth(1).unwrap(), resolver, "{syms}");
            }
            let relocs = output(Command::new("readelf").args(["-rW"]).arg(&exe));
            // Both aliases may share one canonical GOT slot. Decode their getters
            // and require every slot they use to be bound to g's actual resolver.
            // GNU RISC-V duplicates these slots; LLD also allocates local f/g slots.
            // GNU 2.44 AArch64 aborts in BFD for this alias-script fixture.
            for name in ["a", "b"] {
                let row = syms.lines().find(|line| line.ends_with(&format!(" {name}"))).unwrap();
                let fields: Vec<_> = row.split_whitespace().collect();
                let address = u64::from_str_radix(fields[1], 16).unwrap();
                let size = fields[2].parse().unwrap();
                let code = bald_test_support_base::elf_tools::read_at_va(&exe, address, size);
                let mut slots = Vec::new();
                for offset in (0..code.len().saturating_sub(7)).step_by(if target.starts_with("riscv") { 2 } else { 4 })
                {
                    let hi = u32::from_le_bytes(code[offset..offset + 4].try_into().unwrap());
                    let lo = u32::from_le_bytes(code[offset + 4..offset + 8].try_into().unwrap());
                    let pc = address + offset as u64;
                    if target.starts_with("riscv")
                        && hi & 0x7f == 0x17
                        && lo & 0x707f == 0x3003
                        && (lo >> 7) & 31 == 10
                        && (lo >> 15) & 31 == (hi >> 7) & 31
                    {
                        let page = i64::from((hi & 0xfffff000) as i32);
                        let displacement = i64::from((lo as i32) >> 20);
                        slots.push(pc.wrapping_add_signed(page + displacement));
                    } else if target.starts_with("aarch64")
                        && hi & 0x9f000000 == 0x90000000
                        && lo & 0xffc0001f == 0xf9400000
                        && (lo >> 5) & 31 == hi & 31
                    {
                        let immediate = ((hi >> 29) & 3) | (((hi >> 5) & 0x7ffff) << 2);
                        let page = i64::from(((immediate << 11) as i32) >> 11) << 12;
                        slots.push((pc & !4095).wrapping_add_signed(page) + u64::from((lo >> 10) & 0xfff) * 8);
                    }
                }
                assert_eq!(slots.len(), 1, "{target}: {name} getter has no unique GOT load: {code:x?}");
                let slot = slots[0];
                assert!(
                    relocs.lines().any(|line| {
                        let fields: Vec<_> = line.split_whitespace().collect();
                        fields.len() >= 4
                            && fields[2].contains("IRELATIVE")
                            && u64::from_str_radix(fields[0], 16) == Ok(slot)
                            && u64::from_str_radix(fields[3], 16) == u64::from_str_radix(resolver, 16)
                    }),
                    "{target}: {name} slot {slot:x} does not resolve g: {relocs}"
                );
            }
        }
    }
}

#[test]
fn lld_resolvers_observe_previously_bound_symbols() {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let linker = dir.path().join("ld.lld");
    bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), &linker).unwrap();
    let src = dir.path().join("defs.s");
    let a = dir.path().join("defs.o");
    std::fs::write(&src, ".text\n.globl g,f,usef\n.type g,@gnu_indirect_function\n.type f,@gnu_indirect_function\nusef: jmp f@PLT\ng: lea impl(%rip),%rax\nret\nf: sub $8,%rsp\ncall g@PLT\nadd $8,%rsp\ncmp $7,%eax\njne bad\nlea impl(%rip),%rax\nret\nbad: xor %eax,%eax\nret\nimpl: mov $7,%eax\nret\n.section .note.GNU-stack,\"\",@progbits\n").unwrap();
    output(Command::new("clang").arg("-c").arg(src).arg("-o").arg(&a));
    let main = dir.path().join("main.c");
    std::fs::write(
        &main,
        "extern int f(void),g(void),usef(void); int main(void){return f()==7 && g()==7 && usef()==7 ? 0 : 1;}",
    )
    .unwrap();
    for mode in ["-pie", "-no-pie", "-static"] {
        let exe = dir.path().join("exe");
        output(
            Command::new("clang")
                .arg(format!("--ld-path={}", linker.display()))
                .arg(mode)
                .arg(&a)
                .arg(&main)
                .arg("-o")
                .arg(&exe),
        );
        output(&mut Command::new(exe));
    }
    let loader_src = dir.path().join("loader.c");
    let loader = dir.path().join("loader");
    std::fs::write(&loader_src, "#include <dlfcn.h>\nint main(int n,char **v){void *h=dlopen(v[1],RTLD_NOW);if(!h)return 90;int(*f)(void)=dlsym(h,\"usef\");return f && f()==7 ? 0:91;}").unwrap();
    output(Command::new("cc").arg(loader_src).args(["-ldl", "-o"]).arg(&loader));
    for symbolic in [true, false] {
        if !symbolic {
            let src = dir.path().join("defs.s");
            let source = std::fs::read_to_string(&src)
                .unwrap()
                .replace(".type g,@gnu_indirect_function", ".type g,@function")
                .replace("g: lea impl(%rip),%rax\nret", "g: mov $7,%eax\nret");
            std::fs::write(&src, source).unwrap();
            output(Command::new("clang").arg("-c").arg(src).arg("-o").arg(&a));
        }
        let lib = dir.path().join("lib.so");
        let mut link = Command::new(&linker);
        link.args(["--no-fork", "-shared", "-z", "now", "-o"]).arg(&lib).arg(&a);
        if symbolic {
            link.arg("-Bsymbolic");
        }
        output(&mut link);
        output(Command::new(&loader).arg(lib));
    }
}

#[test]
#[cfg(target_os = "linux")]
fn riscv_direct_ifunc_address_allocates_a_dynamic_plt() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("direct.s");
    let obj = dir.path().join("direct.o");
    std::fs::write(&src, ".text\n.globl f,get\n.type f,@gnu_indirect_function\nf: ret\nget: lla a0,f\nret\n").unwrap();
    output(Command::new("clang").args(["-target", "riscv64-linux-gnu", "-c"]).arg(src).arg("-o").arg(&obj));
    let so = dir.path().join("direct.so");
    output(Command::new(bald_bfd_executable()).args(["--no-fork", "-shared", "-o"]).arg(&so).arg(obj));
    let relocs = output(Command::new("readelf").arg("-rW").arg(so));
    assert!(relocs.lines().any(|l| l.contains("JUMP_SLOT") && l.contains(" f ")), "{relocs}");
}

#[test]
fn aarch64_nonalloc_import_values_follow_output_kind() {
    let dir = tempfile::tempdir().unwrap();
    let def = object(dir.path(), "aarch64-linux-gnu", "def", "int dfun(void){return 7;}");
    let lib = dir.path().join("lib.so");
    output(Command::new(bald_bfd_executable()).args(["--no-fork", "-shared", "-o"]).arg(&lib).arg(def));
    let src = dir.path().join("use.s");
    let obj = dir.path().join("use.o");
    std::fs::write(&src,".text\n.globl _start\n_start: bl dfun\n.section .debug_info,\"\",@progbits\n.xword dfun\n.word dfun\n.xword dfun+8\n").unwrap();
    output(Command::new("clang").args(["-target", "aarch64-linux-gnu", "-c"]).arg(src).arg("-o").arg(&obj));
    for mode in ["-no-pie", "-pie", "-shared"] {
        let exe = dir.path().join("exe");
        output(Command::new(bald_bfd_executable()).args(["--no-fork", mode, "-o"]).arg(&exe).arg(&obj).arg(&lib));
        let dump = dir.path().join("debug.bin");
        output(Command::new("llvm-objcopy").arg(format!("--dump-section=.debug_info={}", dump.display())).arg(&exe));
        let bytes = std::fs::read(dump).unwrap();
        let value = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        assert_eq!(value != 0, mode == "-no-pie");
        assert_eq!(u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as u64, value);
        assert_eq!(u64::from_le_bytes(bytes[12..20].try_into().unwrap()), value + 8);
    }
}

// Compare symbol and relocation meaning without requiring cosmetic table/slot
// permutations to match LLD (clanker-docs/output-order-policy.md, requirement 4).
#[cfg(target_os = "linux")]
fn dynamic_symbol_records(image: &Path) -> Vec<String> {
    let text = output(Command::new("readelf").args(["--dyn-syms", "-W"]).arg(image));
    let mut records: Vec<_> = text
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.len() == 8 && matches!(fields[4], "GLOBAL" | "WEAK")).then(|| {
                format!(
                    "{} {} {} {} {} {}",
                    fields[7],
                    fields[3],
                    fields[4],
                    fields[5],
                    if fields[6] == "UND" { "UND" } else { "DEF" },
                    fields[2]
                )
            })
        })
        .collect();
    records.sort();
    records
}

#[cfg(target_os = "linux")]
fn dynamic_relocation_records(image: &Path) -> Vec<String> {
    let text = output(Command::new("readelf").args(["-rW"]).arg(image));
    let mut records: Vec<_> = text
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.len() >= 7 && fields[2].starts_with("R_"))
                .then(|| format!("{} {}", fields[2], fields[4..].join(" ")))
        })
        .collect();
    records.sort();
    records
}

#[test]
#[cfg(target_os = "linux")]
fn lld_raw_symbol_insertion_order() {
    let dir = tempfile::tempdir().unwrap();
    let linker = dir.path().join("ld.lld");
    bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), &linker).unwrap();
    for target in ["x86_64-linux-gnu", "aarch64-linux-gnu", "riscv64-linux-gnu"] {
        let a = object(dir.path(), target, "a", "extern int b2; int a1=1,a2=2; int *ref=&b2;");
        let b = object(dir.path(), target, "b", "int b1=3,b2=4;");
        for hash in ["sysv", "gnu", "both"] {
            for extra in [None, Some("--wrap=b2"), Some("-u"), Some("--trace-symbol=b1")] {
                let mut expected = None;
                let mut bytes = None;
                for threads in [None, Some(1), Some(4)] {
                    let exe = dir.path().join("order.so");
                    let mut cmd = Command::new(&linker);
                    cmd.args(["--no-fork", "-shared", "-o"]).arg(&exe).arg(format!("--hash-style={hash}"));
                    if let Some(threads) = threads {
                        cmd.arg(format!("--threads={threads}"));
                    }
                    if let Some(arg) = extra {
                        cmd.arg(arg);
                        if arg == "-u" {
                            cmd.arg("b1");
                        }
                    }
                    output(cmd.arg(&a).arg(&b));
                    let records = (dynamic_symbol_records(&exe), dynamic_relocation_records(&exe));
                    if let Some(expected) = &expected {
                        assert_eq!(&records, expected);
                    } else {
                        expected = Some(records);
                    }
                    let current = std::fs::read(&exe).unwrap();
                    if let Some(bytes) = &bytes {
                        assert_eq!(&current, bytes, "{target}: {hash}, {extra:?}, {threads:?}");
                    } else {
                        bytes = Some(current);
                    }
                    // Ordinary SysV tables follow input appearance, independent
                    // of -u/trace options. GNU hash may permute bucket members.
                    if hash == "sysv" {
                        let syms = output(Command::new("readelf").args(["--dyn-syms", "-W"]).arg(&exe));
                        let names: Vec<_> = syms
                            .lines()
                            .filter(|line| line.contains("GLOBAL"))
                            .filter_map(|line| line.split_whitespace().last())
                            .collect();
                        assert_eq!(
                            names,
                            if extra == Some("--wrap=b2") {
                                vec!["a1", "a2", "ref", "__wrap_b2", "b1", "b2"]
                            } else {
                                vec!["a1", "a2", "ref", "b2", "b1"]
                            },
                            "{syms}"
                        );
                    }
                }
                let reference = dir.path().join("reference.so");
                let mut cmd = bald_test_support_lld::reference_lld(bald_test_support_lld::Flavor::LdLld);
                cmd.args(["-shared", "-o"]).arg(&reference).arg(format!("--hash-style={hash}"));
                if let Some(arg) = extra {
                    cmd.arg(arg);
                    if arg == "-u" {
                        cmd.arg("b1");
                    }
                }
                output(cmd.arg(&a).arg(&b));
                assert_eq!(
                    expected.unwrap(),
                    (dynamic_symbol_records(&reference), dynamic_relocation_records(&reference)),
                    "{target}: {hash}, {extra:?}"
                );
            }
        }
        let g = object(
            dir.path(),
            target,
            "g",
            "static int impl(void){return 1;} static void *r(void){return impl;} int g(void) __attribute__((ifunc(\"r\")));",
        );
        let f = object(
            dir.path(),
            target,
            "f",
            "int g(void); static int impl(void){return 2;} static void *r(void){return g()?impl:0;} int f(void) __attribute__((ifunc(\"r\")));",
        );
        let usef = object(dir.path(), target, "usef", "int f(void); int api(void){return f();}");
        let archive = dir.path().join("liborder.a");
        let _ = std::fs::remove_file(&archive);
        output(Command::new("ar").arg("rcs").arg(&archive).args([&g, &f, &usef]));
        let exe = dir.path().join("archive.so");
        output(
            Command::new(&linker)
                .args(["--no-fork", "-shared", "-z", "now", "-u", "api", "-o"])
                .arg(&exe)
                .arg(&archive),
        );
        let relocs = output(Command::new("readelf").args(["-rW"]).arg(exe));
        let slots: Vec<_> = relocs.lines().filter(|l| l.contains("JUMP_SLOT")).collect();
        let pos = |n| slots.iter().position(|l| l.contains(n)).unwrap();
        assert!(pos(" g ") < pos(" f "), "{target}: {relocs}");
        // Exchange armap rows without changing physical member order.
        let mut bytes = std::fs::read(&archive).unwrap();
        let count = u32::from_be_bytes(bytes[68..72].try_into().unwrap()) as usize;
        let names = 72 + count * 4;
        assert_eq!(&bytes[names..names + 4], b"g\0f\0");
        for i in 0..4 {
            bytes.swap(72 + i, 76 + i);
        }
        bytes.swap(names, names + 2);
        std::fs::write(&archive, bytes).unwrap();
        let exe = dir.path().join("reversed.so");
        output(
            Command::new(&linker)
                .args(["--no-fork", "-shared", "-z", "now", "-u", "api", "-o"])
                .arg(&exe)
                .arg(&archive),
        );
        let relocs = output(Command::new("readelf").args(["-rW"]).arg(exe));
        let slots: Vec<_> = relocs.lines().filter(|l| l.contains("JUMP_SLOT")).collect();
        let pos = |n| slots.iter().position(|l| l.contains(n)).unwrap();
        assert!(pos(" f ") < pos(" g "), "{target}: {relocs}");
    }
}

#[test]
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
fn lld_local_and_option_ifunc_dependencies_run() {
    let dir = tempfile::tempdir().unwrap();
    let linker = dir.path().join("ld.lld");
    bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), &linker).unwrap();
    let obj = object(
        dir.path(),
        "x86_64-linux-gnu",
        "locals",
        "static int one(void){return 1;} static int two(void){return 2;} static void *rg(void){return one;} int g(void) __attribute__((ifunc(\"rg\"))); static void *rf(void){return g()==1?one:two;} static int f(void) __attribute__((ifunc(\"rf\"))); int main(void){return f()!=1;}",
    );
    output(Command::new("objcopy").arg("--localize-symbol=f").arg(&obj));
    for mode in ["-pie", "-no-pie", "-static"] {
        let exe = dir.path().join("local");
        output(
            Command::new("clang").arg(format!("--ld-path={}", linker.display())).arg(&obj).args([mode, "-o"]).arg(&exe),
        );
        output(&mut Command::new(exe));
    }
    let first = object(
        dir.path(),
        "x86_64-linux-gnu",
        "first",
        "int f(void),g(void); int main(void){return f()!=1 || g()!=1;}",
    );
    let defs = object(
        dir.path(),
        "x86_64-linux-gnu",
        "defs",
        "static int one(void){return 1;} static int two(void){return 2;} int g(void); static void *rf(void){return g()==1?one:two;} int f(void) __attribute__((ifunc(\"rf\"))); static void *rg(void){return one;} int g(void) __attribute__((ifunc(\"rg\")));",
    );
    let script = dir.path().join("extern.ld");
    std::fs::write(&script, "EXTERN(g)").unwrap();
    for option in ["--undefined=g", "--trace-symbol=g", "-T"] {
        for mode in ["-pie", "-no-pie"] {
            let exe = dir.path().join("forced");
            let mut cmd = Command::new("clang");
            cmd.arg(format!("--ld-path={}", linker.display())).args([&first, &defs]).arg(format!("-Wl,{option}"));
            if option == "-T" {
                cmd.arg(format!("-Wl,{}", script.display()));
            }
            output(cmd.args([mode, "-o"]).arg(&exe));
            output(&mut Command::new(exe));
        }
    }
}

#[test]
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
fn sysv_imported_ifunc_observes_initialized_export() {
    let dir = tempfile::tempdir().unwrap();
    let linker = dir.path().join("ld.lld");
    bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), &linker).unwrap();
    let b = object(
        dir.path(),
        "x86_64-linux-gnu",
        "provider",
        "int cb(void); static int one(void){return 1;} static int two(void){return 2;} static void *r(void){return cb()==1?one:two;} int gif(void) __attribute__((ifunc(\"r\")));",
    );
    let a = object(
        dir.path(),
        "x86_64-linux-gnu",
        "consumer",
        "int sel=1; int cb(void){return sel;} int gif(void); int api(void){int (*volatile p)(void)=gif;return p()*10+cb();}",
    );
    let m = object(dir.path(), "x86_64-linux-gnu", "main", "int api(void); int main(void){return api()!=11;}");
    let libb = dir.path().join("libb.so");
    let liba = dir.path().join("liba.so");
    output(Command::new(&linker).args(["--no-fork", "-shared", "--hash-style=sysv", "-o"]).arg(&libb).arg(b));
    output(
        Command::new(&linker).args(["--no-fork", "-shared", "--hash-style=sysv", "-o"]).arg(&liba).arg(a).arg(&libb),
    );
    let exe = dir.path().join("run");
    output(
        Command::new("clang")
            .arg(m)
            .args([&liba, &libb])
            .arg(format!("-Wl,-rpath,{}", dir.path().display()))
            .arg("-o")
            .arg(&exe),
    );
    output(&mut Command::new(exe));
}

#[test]
#[cfg(target_os = "linux")]
fn lld_selected_archive_members_insert_undefined_names_at_load_time() {
    use bald_test_support_lld::{Flavor, reference_lld};
    let dir = tempfile::tempdir().unwrap();
    let linker = dir.path().join("ld.lld");
    bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), &linker).unwrap();
    for target in ["x86_64-linux-gnu", "aarch64-linux-gnu", "riscv64-linux-gnu"] {
        let first = object(
            dir.path(),
            target,
            "first",
            "int external_first(void); int spare(void){return 0;} int first(void){return external_first();}",
        );
        let second = object(
            dir.path(),
            target,
            "second",
            "int external_second(void); int second(void){return external_second();}",
        );
        let root = object(
            dir.path(),
            target,
            "root",
            "int first(void); int second(void); int api(void){return first()+second();}",
        );
        let provider = object(
            dir.path(),
            target,
            "provider",
            "int external_first(void){return 1;} int external_second(void){return 2;}",
        );
        let library = dir.path().join("provider.so");
        output(reference_lld(Flavor::LdLld).arg("-shared").arg(&provider).arg("-o").arg(&library));
        let archive = dir.path().join("selected.a");
        let _ = std::fs::remove_file(&archive);
        output(Command::new("ar").arg("rcs").arg(&archive).args([&first, &second]));
        for backward in [false, true] {
            let mut reference_records = None;
            let mut candidate_bytes = None;
            for threads in [None, Some(1), Some(4)] {
                for reference in [true, false] {
                    if reference && threads.is_some() {
                        continue;
                    }
                    let image = dir.path().join(if reference { "reference.so" } else { "candidate.so" });
                    let mut cmd = if reference { reference_lld(Flavor::LdLld) } else { Command::new(&linker) };
                    if !reference {
                        cmd.arg("--no-fork");
                    }
                    if let Some(threads) = threads {
                        cmd.arg(format!("--threads={threads}"));
                    }
                    cmd.args(["-shared", "--hash-style=sysv", "-o"]).arg(&image);
                    if backward {
                        cmd.arg(&archive).arg(&root);
                    } else {
                        cmd.arg(&root).arg(&archive);
                    }
                    output(cmd.arg(&library));
                    let records = (dynamic_symbol_records(&image), dynamic_relocation_records(&image));
                    if reference {
                        reference_records = Some(records);
                    } else {
                        // No IFUNC is defined here: selected-member insertion
                        // order is cosmetic, but loaded definitions/imports and
                        // all their types/bindings/relocations must match LLD.
                        assert_eq!(Some(&records), reference_records.as_ref(), "{target}, backward={backward}");
                        let bytes = std::fs::read(&image).unwrap();
                        if let Some(expected) = &candidate_bytes {
                            assert_eq!(&bytes, expected, "{target}: {threads:?}");
                        } else {
                            candidate_bytes = Some(bytes);
                        }
                        if target == "x86_64-linux-gnu" {
                            let main = dir.path().join("main.c");
                            let exe = dir.path().join("run");
                            std::fs::write(&main, "int api(void); int main(void){return api();}\n").unwrap();
                            output(
                                Command::new("clang")
                                    .arg(&main)
                                    .arg(&image)
                                    .arg(&library)
                                    .arg(format!("-Wl,-rpath,{}", dir.path().display()))
                                    .arg("-o")
                                    .arg(&exe),
                            );
                            assert_eq!(Command::new(exe).status().unwrap().code(), Some(3));
                        }
                    }
                }
            }
        }
    }
}
