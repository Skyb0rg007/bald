use std::path::Path;
use std::process::Command;
fn output(command: &mut Command) -> String {
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "{command:?} {:?}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}
fn object(dir: &Path, target: &str, name: &str, source: &str) -> std::path::PathBuf {
    let src = dir.join(format!("{name}.c"));
    let obj = dir.join(format!("{name}.o"));
    std::fs::write(&src, source).unwrap();
    output(
        Command::new("clang")
            .args(["-target", target, "-fPIC", "-O0", "-c"])
            .arg(src)
            .arg("-o")
            .arg(&obj),
    );
    obj
}
#[test]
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
            bald_test_support_base::fs::make_file_link(
                Path::new(env!("CARGO_BIN_EXE_bald")),
                &linker,
            )
            .unwrap();
            let mut cmd = Command::new(linker);
            cmd.args(["--no-fork", "-shared", "-z", "now", "-o"])
                .arg(&exe)
                .arg(&obj);
            output(&mut cmd);
            let relocs = output(Command::new("readelf").args(["-rW"]).arg(&exe));
            let slots: Vec<_> = relocs
                .lines()
                .filter(|line| line.contains("JUMP_SLOT"))
                .collect();
            if !lld && target != "x86_64-linux-gnu" {
                let imported = slots.iter().position(|l| l.contains(" imported ")).unwrap();
                for name in [" f ", " g "] {
                    assert!(
                        slots.iter().position(|l| l.contains(name)).unwrap() > imported,
                        "{target}: {relocs}"
                    );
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
        output(
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .args(["--no-fork", "-shared", "-o"])
                .arg(&exe)
                .arg(protected),
        );
        let syms = output(Command::new("readelf").args(["--dyn-syms", "-W"]).arg(&exe));
        assert!(
            syms.lines()
                .any(|l| l.contains("IFUNC") && l.ends_with(" p")),
            "{syms}"
        );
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
        let exe = dir.path().join("alias.so");
        output(
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .args(["--no-fork", "-shared", "-Bsymbolic", "-o"])
                .arg(&exe)
                .arg(&obj)
                .arg(uses)
                .arg(script),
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
            let alias = syms
                .lines()
                .find(|l| l.contains("IFUNC") && l.ends_with(&format!(" {name}")))
                .unwrap();
            assert_eq!(alias.split_whitespace().nth(1).unwrap(), resolver, "{syms}");
        }
        let relocs = output(Command::new("readelf").args(["-rW"]).arg(&exe));
        assert!(
            relocs.lines().filter(|l| l.contains("IRELATIVE")).count() >= 2,
            "{target}: {relocs}"
        );
    }
}

#[test]
fn lld_resolvers_observe_previously_bound_symbols() {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let linker = dir.path().join("ld.lld");
    bald_test_support_base::fs::make_file_link(Path::new(env!("CARGO_BIN_EXE_bald")), &linker)
        .unwrap();
    let src = dir.path().join("defs.s");
    let a = dir.path().join("defs.o");
    std::fs::write(&src, ".text\n.globl g,f,usef\n.type g,@gnu_indirect_function\n.type f,@gnu_indirect_function\nusef: jmp f@PLT\ng: lea impl(%rip),%rax\nret\nf: sub $8,%rsp\ncall g@PLT\nadd $8,%rsp\ncmp $7,%eax\njne bad\nlea impl(%rip),%rax\nret\nbad: xor %eax,%eax\nret\nimpl: mov $7,%eax\nret\n.section .note.GNU-stack,\"\",@progbits\n").unwrap();
    output(Command::new("clang").arg("-c").arg(src).arg("-o").arg(&a));
    let main = dir.path().join("main.c");
    std::fs::write(&main, "extern int f(void),g(void),usef(void); int main(void){return f()==7 && g()==7 && usef()==7 ? 0 : 1;}").unwrap();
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
    output(
        Command::new("cc")
            .arg(loader_src)
            .args(["-ldl", "-o"])
            .arg(&loader),
    );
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
        link.args(["--no-fork", "-shared", "-z", "now", "-o"])
            .arg(&lib)
            .arg(&a);
        if symbolic {
            link.arg("-Bsymbolic");
        }
        output(&mut link);
        output(Command::new(&loader).arg(lib));
    }
}

#[test]
fn riscv_direct_ifunc_address_allocates_a_dynamic_plt() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("direct.s");
    let obj = dir.path().join("direct.o");
    std::fs::write(
        &src,
        ".text\n.globl f,get\n.type f,@gnu_indirect_function\nf: ret\nget: lla a0,f\nret\n",
    )
    .unwrap();
    output(
        Command::new("clang")
            .args(["-target", "riscv64-linux-gnu", "-c"])
            .arg(src)
            .arg("-o")
            .arg(&obj),
    );
    let so = dir.path().join("direct.so");
    output(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-shared", "-o"])
            .arg(&so)
            .arg(obj),
    );
    let relocs = output(Command::new("readelf").arg("-rW").arg(so));
    assert!(
        relocs
            .lines()
            .any(|l| l.contains("JUMP_SLOT") && l.contains(" f ")),
        "{relocs}"
    );
}

#[test]
fn aarch64_nonalloc_import_values_follow_output_kind() {
    let dir = tempfile::tempdir().unwrap();
    let def = object(
        dir.path(),
        "aarch64-linux-gnu",
        "def",
        "int dfun(void){return 7;}",
    );
    let lib = dir.path().join("lib.so");
    output(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-shared", "-o"])
            .arg(&lib)
            .arg(def),
    );
    let src = dir.path().join("use.s");
    let obj = dir.path().join("use.o");
    std::fs::write(&src,".text\n.globl _start\n_start: bl dfun\n.section .debug_info,\"\",@progbits\n.xword dfun\n.word dfun\n.xword dfun+8\n").unwrap();
    output(
        Command::new("clang")
            .args(["-target", "aarch64-linux-gnu", "-c"])
            .arg(src)
            .arg("-o")
            .arg(&obj),
    );
    for mode in ["-no-pie", "-pie", "-shared"] {
        let exe = dir.path().join("exe");
        output(
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .args(["--no-fork", mode, "-o"])
                .arg(&exe)
                .arg(&obj)
                .arg(&lib),
        );
        let dump = dir.path().join("debug.bin");
        output(
            Command::new("llvm-objcopy")
                .arg(format!("--dump-section=.debug_info={}", dump.display()))
                .arg(&exe),
        );
        let bytes = std::fs::read(dump).unwrap();
        let value = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        assert_eq!(value != 0, mode == "-no-pie");
        assert_eq!(
            u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as u64,
            value
        );
        assert_eq!(
            u64::from_le_bytes(bytes[12..20].try_into().unwrap()),
            value + 8
        );
    }
}
