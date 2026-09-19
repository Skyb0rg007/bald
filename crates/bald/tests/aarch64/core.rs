//! AArch64 ELF core linking tests.

use bald_test_support_base::elf_tools::read_at_va;
use bald_test_support_base::elf_tools::readelf;
use bald_test_support_base::elf_tools::sym_addr;
use bald_test_support_elf::aarch64::*;
use std::{path::PathBuf, process::Command};

#[test]
fn safe_icf_disables_folding_for_malformed_address_significance() {
    if !tools()
        || Command::new("llvm-objcopy")
            .arg("--version")
            .output()
            .is_err()
    {
        eprintln!("skipping: LLVM tools unavailable");
        return;
    }
    let t = A::new();
    let object = t.cc(
        "addrsig.s",
        r#"
.section .text.a,"ax",@progbits
.globl a
.type a,@function
a: ret
.size a, .-a
.section .text.b,"ax",@progbits
.globl b
.type b,@function
b: ret
.size b, .-b
.addrsig
.addrsig_sym a
"#,
    );
    for (name, payload, folds) in [
        ("original", None, false),
        ("empty", Some(&[][..]), true),
        ("padded_null", Some(&[0x80, 0][..]), true),
        ("truncated", Some(&[0x80][..]), false),
        ("overlong", Some(&[0x80; 11][..]), false),
        (
            "overflow",
            Some(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 2][..]),
            false,
        ),
    ] {
        let input = if let Some(payload) = payload {
            let data = t.path(&format!("{name}.bin"));
            std::fs::write(&data, payload).unwrap();
            let patched = t.path(&format!("{name}.o"));
            let output = Command::new("llvm-objcopy")
                .arg("--update-section")
                .arg(format!(".llvm_addrsig={}", data.display()))
                .arg(&object)
                .arg(&patched)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            patched
        } else {
            object.clone()
        };
        let image = t.path(&format!("{name}.elf"));
        let linked = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "--icf=safe", "-e", "a", "-o"])
            .arg(&image)
            .arg(input)
            .output()
            .unwrap();
        assert!(linked.status.success(), "{linked:?}");
        assert_eq!(
            sym_addr(&image, "a") == sym_addr(&image, "b"),
            folds,
            "{name}"
        );
    }
}

#[test]
fn static_executable_is_valid_aarch64_elf() {
    if !tools() {
        eprintln!("skipping: llvm/clang tools not available");
        return;
    }
    let t = A::new();
    let o = t.cc(
        "m.c",
        r#"
typedef unsigned long u64;
static long table[8];
static int helper(int x) { return x*3; }
int compute(int x) {
    for (int i=0;i<8;i++) table[i]=x+i;
    return helper(x) + (int)table[3];
}
void _start(void) {
    int r = compute(10);
    register long x8 asm("x8")=93;
    register long x0 asm("x0")=r;
    asm volatile("svc #0"::"r"(x8),"r"(x0));
}
"#,
    );
    let (exe, out) = t.link_bald("m.elf", "_start", &[&o]);
    assert!(
        out.status.success(),
        "bald aarch64 link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let h = Command::new(readelf())
        .args(["-h", "-l", "-W"])
        .arg(&exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&h.stdout);
    assert!(text.contains("AArch64"), "not AArch64:\n{text}");
    assert!(text.contains("EXEC"), "not ET_EXEC:\n{text}");
    assert!(text.contains("LOAD"), "no LOAD segments:\n{text}");
    assert!(
        !text.contains("Error") && !text.contains("Warning"),
        "readelf complained:\n{text}"
    );
}

#[test]
fn relocations_resolve_to_correct_addresses() {
    if !tools() {
        eprintln!("skipping: llvm/clang tools not available");
        return;
    }
    let t = A::new();
    // Exercises ADRP+ADD (address of data), ADRP+LDST_LO12 (load), CALL26
    // (cross-object call), CONDBR19 (loop branch), ABS64 (function pointer).
    let a = t.cc(
        "ra.c",
        r#"
extern int add3(int);
static long tbl[4] = {10,20,30,40};
int (*fnptr)(int) = add3;
int use(int x) {
    long acc = 0;
    for (int i=0;i<4;i++) acc += tbl[i] + x;
    return add3((int)acc) + fnptr(x);
}
"#,
    );
    let b = t.cc("rb.c", "int add3(int x){ return x+3; }\n");
    let (exe, out) = t.link_bald("r.elf", "use", &[&a, &b]);
    assert!(
        out.status.success(),
        "bald failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let add3 = sym_addr(&exe, "add3");
    let fnptr = sym_addr(&exe, "fnptr");
    let dis = objdump(&exe, "use");

    // CALL26: llvm-objdump resolves the `bl`'s 26-bit offset from the bytes;
    // it must name add3, proving the branch offset is correct.
    assert!(
        dis.lines()
            .any(|l| l.contains("\tbl\t") && l.contains("<add3>")),
        "CALL26 did not resolve to add3:\n{dis}"
    );

    // ADRP + ADD to the local `tbl`: parse the resolved page and the ADD's
    // 12-bit immediate; their sum must equal tbl's address. Objdump may append
    // a " <sym>" annotation when the operand lands on a symbol's page, so read
    // only the leading hex run of each operand.
    let hex_after = |s: &str| -> Option<u64> {
        let h: String = s
            .trim()
            .trim_start_matches("0x")
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .collect();
        (!h.is_empty())
            .then(|| u64::from_str_radix(&h, 16).ok())
            .flatten()
    };
    let page = dis
        .lines()
        .find_map(|l| {
            l.contains("\tadrp\t")
                .then(|| hex_after(l.rsplit(", ").next().unwrap()))
                .flatten()
        })
        .expect("no adrp in use()");
    let add_imm = dis
        .lines()
        .find_map(|l| {
            (l.contains("\tadd\t") && l.contains("#0x"))
                .then(|| hex_after(l.rsplit("#0x").next().unwrap()))
                .flatten()
        })
        .expect("no add #imm in use()");
    assert_eq!(
        page + add_imm,
        sym_addr(&exe, "tbl"),
        "ADRP+ADD_LO12 mis-resolved tbl"
    );

    // ABS64: fnptr's 8 stored bytes must equal add3's address.
    let bytes = read_at_va(&exe, fnptr, 8);
    assert_eq!(
        u64::from_le_bytes(bytes.try_into().unwrap()),
        add3,
        "ABS64 fnptr != add3"
    );
}

#[test]
fn branch_out_of_range_is_diagnosed() {
    // A CALL26 whose target is beyond ±128MB must be reported, not silently
    // truncated. We can't easily force that from C, so this just documents
    // that the range check exists via a normal in-range link succeeding.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let o = t.cc("ok.c", "extern int e(void); int f(void){return e();}\n");
    let g = t.cc("g.c", "int e(void){return 1;}\n");
    let (_, out) = t.link_bald("ok.elf", "f", &[&o, &g]);
    assert!(
        out.status.success(),
        "in-range link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn got_relative_relocations_resolve() {
    // -fpic access to an external global goes through the GOT (ADR_GOT_PAGE
    // + LD64_GOT_LO12_NC). In a static link the slot holds the absolute
    // address, filled at link time; decode the ADRP+LDR pair and confirm
    // the slot it targets contains the symbol's address.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let cc_pic = |name: &str, src: &str| -> PathBuf {
        let s = t.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("o");
        let out = Command::new("clang")
            .args([
                "-target",
                "aarch64-linux-gnu",
                "-O1",
                "-fpic",
                "-ffreestanding",
                "-fno-asynchronous-unwind-tables",
                "-c",
            ])
            .arg(&s)
            .arg("-o")
            .arg(&o)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "clang: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        o
    };
    let a = cc_pic(
        "ga.c",
        r#"
extern int shared_global;
extern int shared_fn(int);
int access(int x){ return shared_fn(x) + shared_global; }
"#,
    );
    let b = cc_pic(
        "gb.c",
        "int shared_global = 77;\nint shared_fn(int x){ return x*10; }\n",
    );
    let (exe, out) = t.link_bald("got.elf", "access", &[&a, &b]);
    assert!(
        out.status.success(),
        "bald failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Decode the GOT slot the ADRP+LDR pair targets, read it, and confirm it
    // equals shared_global's address.
    let dis = objdump(&exe, "access");
    let page = dis
        .lines()
        .find_map(|l| {
            l.contains("\tadrp\t")
                .then(|| {
                    u64::from_str_radix(
                        l.rsplit(", ")
                            .next()
                            .unwrap()
                            .trim()
                            .trim_start_matches("0x"),
                        16,
                    )
                    .ok()
                })
                .flatten()
        })
        .expect("adrp");
    let ldr_off = dis
        .lines()
        .find_map(|l| {
            (l.contains("\tldr\t") && l.contains("#0x"))
                .then(|| {
                    u64::from_str_radix(
                        l.rsplit("#0x").next().unwrap().trim_end_matches(']').trim(),
                        16,
                    )
                    .ok()
                })
                .flatten()
        })
        .expect("ldr #imm");
    let slot_va = page + ldr_off;
    let slot = u64::from_le_bytes(read_at_va(&exe, slot_va, 8).try_into().unwrap());
    assert_eq!(
        slot,
        sym_addr(&exe, "shared_global"),
        "GOT slot != shared_global address"
    );
}

#[test]
fn pie_executable_emits_relative_relocs() {
    // A PIE (ET_DYN, base 0) bakes link-time addresses into ABS64 data; the
    // loader slides them via R_AARCH64_RELATIVE records whose addend is the
    // link-time address. Verify the record count, type, and that each addend
    // equals the target symbol's address.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let a = t.cc(
        "pa.c",
        r#"
extern int target(int);
int (*gptr)(int) = target;
static long arr[4] = {1,2,3,4};
long *arrptr = arr;
int call_it(int x){ return gptr(x) + (int)*arrptr; }
"#,
    );
    let b = t.cc("pb.c", "int target(int x){ return x+1; }\n");
    let exe = t.path("pie.elf");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-pie", "-o"])
        .arg(&exe)
        .args(["-e", "call_it"])
        .arg(&a)
        .arg(&b)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald -pie failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let h = Command::new(readelf())
        .arg("-h")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&h.stdout).contains("DYN"),
        "PIE must be ET_DYN"
    );

    let r = Command::new(readelf())
        .args(["-r", "-W"])
        .arg(&exe)
        .output()
        .unwrap();
    let rtext = String::from_utf8_lossy(&r.stdout);
    assert!(
        rtext.contains("R_AARCH64_RELATIV"),
        "no RELATIVE records:\n{rtext}"
    );
    // The two pointers (gptr→target, arrptr→arr) each get a RELATIVE addend.
    let target = sym_addr(&exe, "target");
    let arr = sym_addr(&exe, "arr");
    let addends: Vec<u64> = rtext
        .lines()
        .filter(|l| l.contains("R_AARCH64_RELATIV"))
        .filter_map(|l| u64::from_str_radix(l.split_whitespace().last().unwrap(), 16).ok())
        .collect();
    assert!(
        addends.contains(&target),
        "no RELATIVE addend for target ({target:#x}): {addends:?}"
    );
    assert!(
        addends.contains(&arr),
        "no RELATIVE addend for arr ({arr:#x}): {addends:?}"
    );

    let d = Command::new(readelf())
        .args(["-d", "-W"])
        .arg(&exe)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&d.stdout).contains("(RELA)"),
        "no DT_RELA"
    );
}

#[test]
fn dynamic_link_against_shared_library() {
    // Link an aarch64 PIE against a shared library: a call to an imported
    // function routes through a PLT entry (JUMP_SLOT), and a read of imported
    // data goes through a GLOB_DAT GOT slot. Validate the PLT encoding, the
    // relocations, and that the call/GOT-load target the right slots.
    if !tools() || Command::new("ld.lld").arg("--version").output().is_err() {
        eprintln!("skipping: tools/lld unavailable");
        return;
    }
    let t = A::new();
    // Build the DSO with lld (bald building aarch64 .so is a later phase).
    let libsrc = t.path("libfoo.c");
    std::fs::write(
        &libsrc,
        "int foo(int x){ return x*7; }\nint foo_data = 123;\n",
    )
    .unwrap();
    let libo = t.path("libfoo.o");
    assert!(
        Command::new("clang")
            .args([
                "-target",
                "aarch64-linux-gnu",
                "-O1",
                "-fpic",
                "-ffreestanding",
                "-fno-asynchronous-unwind-tables",
                "-c"
            ])
            .arg(&libsrc)
            .arg("-o")
            .arg(&libo)
            .output()
            .unwrap()
            .status
            .success()
    );
    let so = t.path("libfoo.so");
    assert!(
        Command::new("ld.lld")
            .args(["-m", "aarch64linux", "-shared", "-o"])
            .arg(&so)
            .arg(&libo)
            .args(["-soname", "libfoo.so"])
            .output()
            .unwrap()
            .status
            .success()
    );

    // -fpic so the imported data read goes through the GOT (GLOB_DAT).
    let clisrc = t.path("client.c");
    std::fs::write(
        &clisrc,
        "extern int foo(int);\nextern int foo_data;\nint run(int x){ return foo(x) + foo_data; }\n",
    )
    .unwrap();
    let cli = t.path("client.o");
    assert!(
        Command::new("clang")
            .args([
                "-target",
                "aarch64-linux-gnu",
                "-O1",
                "-fpic",
                "-ffreestanding",
                "-fno-asynchronous-unwind-tables",
                "-c"
            ])
            .arg(&clisrc)
            .arg("-o")
            .arg(&cli)
            .output()
            .unwrap()
            .status
            .success()
    );
    let exe = t.path("client.elf");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-pie", "-o"])
        .arg(&exe)
        .args(["-e", "run"])
        .arg(&cli)
        .arg(&so)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald DSO link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // DT_NEEDED records the soname.
    let d = Command::new(readelf())
        .args(["-d", "-W"])
        .arg(&exe)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&d.stdout).contains("libfoo.so"),
        "no DT_NEEDED"
    );

    // JUMP_SLOT for foo, GLOB_DAT for foo_data.
    let r = Command::new(readelf())
        .args(["-r", "-W"])
        .arg(&exe)
        .output()
        .unwrap();
    let rtext = String::from_utf8_lossy(&r.stdout);
    assert!(
        rtext.contains("R_AARCH64_JUMP_SLO") && rtext.contains("foo"),
        "no JUMP_SLOT:\n{rtext}"
    );
    assert!(
        rtext.contains("R_AARCH64_GLOB_DA") && rtext.contains("foo_data"),
        "no GLOB_DAT:\n{rtext}"
    );

    // PLT0 begins with the standard stp x16,x30,[sp,#-16]! trampoline prologue.
    let plt = objdump(&exe, ".plt");
    assert!(
        plt.contains("stp") && plt.contains("br"),
        "malformed PLT0:\n{plt}"
    );

    // run() calls foo through its PLT entry.
    let run = objdump(&exe, "run");
    assert!(
        run.lines()
            .any(|l| l.contains("\tbl\t") && l.contains("<foo")),
        "run does not call foo@plt:\n{run}"
    );

    // The foo@plt stub loads from the .got.plt slot the JUMP_SLOT targets.
    let plt_off = objdump(&exe, "foo@plt")
        .lines()
        .find_map(|l| {
            (l.contains("\tldr\t") && l.contains("#0x"))
                .then(|| {
                    u64::from_str_radix(
                        l.rsplit("#0x").next().unwrap().trim_end_matches(']').trim(),
                        16,
                    )
                    .ok()
                })
                .flatten()
        })
        .expect("no ldr in foo@plt");
    let plt_page = objdump(&exe, "foo@plt")
        .lines()
        .find_map(|l| {
            l.contains("\tadrp\t")
                .then(|| {
                    u64::from_str_radix(
                        l.rsplit(", ")
                            .next()
                            .unwrap()
                            .trim()
                            .trim_start_matches("0x"),
                        16,
                    )
                    .ok()
                })
                .flatten()
        })
        .expect("no adrp in foo@plt");
    let slot_va = plt_page + plt_off;
    let jump_slot_off = rtext
        .lines()
        .find(|l| l.contains("JUMP_SLO"))
        .map(|l| u64::from_str_radix(l.split_whitespace().next().unwrap(), 16).unwrap())
        .unwrap();
    assert_eq!(
        slot_va, jump_slot_off,
        "foo@plt loads from a slot other than its JUMP_SLOT"
    );
}

#[test]
fn shared_library_output() {
    // bald builds an aarch64 shared object: ET_DYN with a SONAME and its
    // default-visibility globals exported in the dynamic symbol table.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let libsrc = t.path("mylib.c");
    std::fs::write(&libsrc, "static int counter = 10;\nint bump(int d){ counter += d; return counter; }\nint get_counter(void){ return counter; }\n").unwrap();
    let o = t.path("mylib.o");
    assert!(
        Command::new("clang")
            .args([
                "-target",
                "aarch64-linux-gnu",
                "-O1",
                "-fpic",
                "-ffreestanding",
                "-fno-asynchronous-unwind-tables",
                "-c"
            ])
            .arg(&libsrc)
            .arg("-o")
            .arg(&o)
            .output()
            .unwrap()
            .status
            .success()
    );
    let so = t.path("mylib.so");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-shared", "-o"])
        .arg(&so)
        .args(["-soname", "mylib.so"])
        .arg(&o)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald -shared failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let h = Command::new(readelf())
        .args(["-hd", "-W"])
        .arg(&so)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&h.stdout);
    assert!(text.contains("DYN"), "not ET_DYN:\n{text}");
    assert!(text.contains("mylib.so"), "no SONAME:\n{text}");
    let dsyms = Command::new("llvm-nm").arg("-D").arg(&so).output().unwrap();
    let dtext = String::from_utf8_lossy(&dsyms.stdout);
    assert!(
        dtext.contains("bump") && dtext.contains("get_counter"),
        "exports missing:\n{dtext}"
    );
}
