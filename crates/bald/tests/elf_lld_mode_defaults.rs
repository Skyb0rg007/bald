//! What ld.lld does differently from GNU ld with the same options: a
//! warned undefined symbol in a shared library, `--retain-symbols-file`, a
//! missing entry symbol, `.gnu.warning.SYM`, GNU-only `-z` keywords, a
//! DSO's `.preinit_array`, fat LTO objects, `--push-state` and
//! `--warn-symbol-ordering`.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{clang_object, readelf_stdout};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn link(t: &TestDir, lld: bool, inputs: &[&Path], flags: &[&str]) -> Output {
    let program = if lld {
        let lld = t.path("ld.lld");
        if !lld.exists() {
            std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
        }
        lld
    } else {
        bald_executable()
    };
    Command::new(program)
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "-o"])
        .arg(t.path("image"))
        .args(flags)
        .args(inputs)
        .output()
        .unwrap()
}

fn success(out: &Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{stderr}");
    stderr
}

fn x86_64(t: &TestDir, name: &str, source: &str) -> PathBuf {
    clang_object(&t.path(name), source, &["-target", "x86_64-linux-gnu"])
}

/// A refused undefined symbol that is only warned about (or reported under
/// `--noinhibit-exec`) is still the loader's to bind: both linkers keep the
/// import rather than settling it to zero.
#[test]
fn warned_undefined_symbols_stay_imports_of_a_shared_library() {
    let t = TestDir::new();
    let object = x86_64(&t, "u.s", ".globl g\ng: call undef_fn@PLT\n ret\n");
    for lld in [false, true] {
        for refusal in ["-zdefs", "--no-undefined", "--unresolved-symbols=report-all"] {
            for waiver in ["--warn-unresolved-symbols", "--noinhibit-exec"] {
                let flags = ["-shared", refusal, waiver];
                let stderr = success(&link(&t, lld, &[&object], &flags));
                assert!(stderr.contains("undef_fn"), "{flags:?}: {stderr}");
                let relocs = readelf_stdout(&["-rW"], &t.path("image"));
                assert!(
                    relocs.contains("R_X86_64_JUMP_SLOT") && relocs.contains("undef_fn"),
                    "lld={lld} {flags:?}: {relocs}"
                );
            }
        }
    }
}

/// LLD 23 and GNU ld filter only `.symtab` with `--retain-symbols-file`.
#[test]
fn lld_retain_symbols_file_preserves_dynamic_exports() {
    let t = TestDir::new();
    let object = x86_64(&t, "r.s", ".globl keep1, drop1\nkeep1: ret\ndrop1: ret\n");
    let list = t.path("list");
    std::fs::write(&list, "keep1\n").unwrap();
    let list = list.to_str().unwrap();
    let flags = ["-shared", "--retain-symbols-file", list];
    let symbol =
        |table: &str, name: &str| table.lines().find(|line| line.ends_with(&format!(" {name}"))).map(str::to_owned);
    success(&link(&t, true, &[&object], &flags));
    let dynsym = readelf_stdout(&["--dyn-syms", "-W"], &t.path("image"));
    assert!(symbol(&dynsym, "keep1").is_some(), "{dynsym}");
    assert!(symbol(&dynsym, "drop1").is_some(), "{dynsym}");
    let symtab = readelf_stdout(&["-sW"], &t.path("image"));
    let symtab = symtab.split("Symbol table '.symtab'").last().unwrap();
    assert!(symbol(symtab, "drop1").is_none(), "{symtab}");

    success(&link(&t, false, &[&object], &flags));
    let dynsym = readelf_stdout(&["--dyn-syms", "-W"], &t.path("image"));
    assert!(symbol(&dynsym, "drop1").is_some(), "{dynsym}");
}

/// ld.lld never falls back to `.text` for a missing entry symbol; both
/// still read a number as the address.
#[test]
fn lld_missing_entry_sets_no_start_address() {
    let t = TestDir::new();
    let object = x86_64(&t, "e.s", ".globl main\nmain: ret\n");
    let entry = |t: &TestDir| {
        let header = readelf_stdout(&["-h"], &t.path("image"));
        header
            .lines()
            .find(|line| line.contains("Entry point address"))
            .unwrap()
            .split_whitespace()
            .last()
            .unwrap()
            .to_owned()
    };
    let stderr = success(&link(&t, true, &[&object], &["-e", "nosuch"]));
    assert!(stderr.contains("cannot find entry symbol nosuch; not setting start address"), "{stderr}");
    assert_eq!(entry(&t), "0x0");
    success(&link(&t, true, &[&object], &["-e", "0x1234"]));
    assert_eq!(entry(&t), "0x1234");
    let stderr = success(&link(&t, false, &[&object], &["-e", "nosuch"]));
    assert!(stderr.contains("defaulting to"), "{stderr}");
    assert_ne!(entry(&t), "0x0");
}

/// `.gnu.warning.SYM` is GNU ld's message to deliver; ld.lld says nothing.
#[test]
fn lld_delivers_no_gnu_warning_messages() {
    let t = TestDir::new();
    let warned = x86_64(
        &t,
        "w.s",
        ".section .gnu.warning.foo,\"\",@progbits\n.ascii \"foo is bad\\0\"\n\
         .text\n.globl foo\nfoo: ret\n",
    );
    let user = x86_64(&t, "s.s", ".globl _start\n_start: call foo\n");
    let inputs = [user.as_path(), warned.as_path()];
    assert!(success(&link(&t, false, &inputs, &[])).contains("foo is bad"));
    let stderr = success(&link(&t, true, &inputs, &[]));
    assert!(!stderr.contains("foo is bad"), "{stderr}");
}

/// ld.lld warns about `-z` keywords only GNU ld knows and changes nothing.
#[test]
fn lld_ignores_gnu_only_z_keywords() {
    let t = TestDir::new();
    let object = x86_64(&t, "z.s", ".globl f\nf: ret\n");
    let flags = ["-shared", "-z", "nodump", "-z", "loadfltr"];
    success(&link(&t, false, &[&object], &flags));
    let dynamic = readelf_stdout(&["-dW"], &t.path("image"));
    assert!(dynamic.contains("NODUMP"), "{dynamic}");
    let stderr = success(&link(&t, true, &[&object], &flags));
    assert!(stderr.contains("unknown -z value: nodump") && stderr.contains("unknown -z value: loadfltr"), "{stderr}");
    let dynamic = readelf_stdout(&["-dW"], &t.path("image"));
    assert!(!dynamic.contains("NODUMP") && !dynamic.contains("LOADFLTR"), "{dynamic}");
}

/// GNU ld refuses `.preinit_array` in a shared library; ld.lld writes it
/// with its DT_PREINIT_ARRAY.
#[test]
fn lld_keeps_a_shared_library_preinit_array() {
    let t = TestDir::new();
    let object = x86_64(&t, "p.s", ".section .preinit_array,\"aw\",@preinit_array\n.quad 0\n");
    assert!(!link(&t, false, &[&object], &["-shared"]).status.success());
    success(&link(&t, true, &[&object], &["-shared"]));
    let dynamic = readelf_stdout(&["-dW"], &t.path("image"));
    assert!(dynamic.contains("(PREINIT_ARRAY)"), "{dynamic}");
}

/// Fat-LTO options leave native-only inputs unchanged. An
/// unmatched `--push-state` is fine in ld.lld, and it warns of ordering
/// file names it cannot place by default.
#[test]
fn lld_option_defaults() {
    let t = TestDir::new();
    let object = x86_64(&t, "o.s", ".globl _start\n_start: ret\n");
    success(&link(&t, true, &[&object], &["--no-fat-lto-objects"]));
    success(&link(&t, true, &[&object], &["--fat-lto-objects"]));

    success(&link(&t, true, &[&object], &["--push-state", "--as-needed"]));
    success(&link(&t, false, &[&object], &["--push-state", "--as-needed"]));

    let order = t.path("order");
    std::fs::write(&order, "_start\nnowhere\n").unwrap();
    let order = format!("--symbol-ordering-file={}", order.display());
    let stderr = success(&link(&t, true, &[&object], &[&order]));
    assert!(stderr.contains("nowhere"), "{stderr}");
    let quiet = ["--no-warn-symbol-ordering", order.as_str()];
    let stderr = success(&link(&t, true, &[&object], &quiet));
    assert!(!stderr.contains("nowhere"), "{stderr}");
}

/// ld.lld `-r` drops a `.L` temporary the assembler kept in a merge-string
/// section unless a live relocation still names it; a named one keeps its
/// symbol, since merging moves the string a section offset would name.
#[test]
fn lld_relocatable_keeps_referenced_merge_string_temporaries() {
    let t = TestDir::new();
    let source = ".globl _start\n_start: leaq .Lused(%rip), %rax\n ret\n\
                  .section .rodata.str1.1,\"aMS\",@progbits,1\n\
                  .Lunused: .asciz \"zzz\"\n.Lused: .asciz \"hello\"\n";
    let object = clang_object(&t.path("m.s"), source, &["-target", "x86_64-linux-gnu", "-Wa,-L"]);
    assert!(readelf_stdout(&["-sW"], &object).contains(".Lunused"));
    success(&link(&t, true, &[&object], &["-r"]));
    let symbols = readelf_stdout(&["-sW"], &t.path("image"));
    assert!(!symbols.contains(".Lunused"), "{symbols}");
    assert!(symbols.contains(".Lused"), "{symbols}");
    let relocs = readelf_stdout(&["-rW"], &t.path("image"));
    assert!(relocs.contains(".Lused - 4"), "{relocs}");
    // GNU ld keeps every local of a relocatable link.
    success(&link(&t, false, &[&object], &["-r"]));
    let symbols = readelf_stdout(&["-sW"], &t.path("image"));
    assert!(symbols.contains(".Lunused"), "{symbols}");
}

/// Outside a shared library a call to `__tls_get_addr` nothing defines is
/// an error unless relaxed away, but once undefined symbols are waived
/// ld.lld settles it to zero like any other. A waived strong reference is
/// not a weak one, so the branch to 0 must still reach: LLD 23 links it at
/// its own LoongArch base (text near 0x20000) and refuses it as out of range
/// with `--image-base=0x120000000`, the GNU base Bald keeps in both modes.
#[test]
fn lld_waived_undefined_tls_get_addr_is_settled() {
    let t = TestDir::new();
    let source = ".globl _start\n_start: la.tls.gd $a0, x\n bl %plt(__tls_get_addr)\n ret\n\
                  .section .tbss,\"awT\",@nobits\n.globl x\nx: .space 4\n";
    let object = clang_object(&t.path("g.s"), source, &["-target", "loongarch64-linux-gnu"]);
    assert!(!link(&t, true, &[&object], &[]).status.success());
    for flags in [&["-z", "undefs"][..], &["-pie", "--unresolved-symbols=ignore-all"], &["--warn-unresolved-symbols"]] {
        let near = [flags, &["--image-base=0x10000"]].concat();
        let stderr = success(&link(&t, true, &[&object], &near));
        assert!(!stderr.contains("R_LARCH_B26"), "{flags:?}: {stderr}");
        // The `bl` at _start+8 encodes 0 - P, not a truncated displacement.
        let text = readelf_stdout(&["-x", ".text"], &t.path("image"));
        assert!(text.contains("fffbff55"), "{flags:?}: {text}");
    }
    for flags in [&["-z", "undefs"][..], &["--warn-unresolved-symbols"]] {
        let far = [flags, &["--image-base=0x120000000"]].concat();
        let out = link(&t, true, &[&object], &far);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{flags:?}: {stderr}");
        assert!(stderr.contains("R_LARCH_B26"), "{flags:?}: {stderr}");
    }
}

/// ld.lld fetches a lazy member for any reference, including one from a
/// member later in the same archive. A shared library's selected member that
/// calls an internal function defined earlier in its archive still links
/// (PyTorch's libpthreadpool.a: pthreads.c.o uses memory.c.o).
#[test]
fn lld_shared_link_extracts_an_earlier_member_for_a_later_ones_reference() {
    let t = TestDir::new();
    let definer = x86_64(&t, "b.s", ".globl alloc_it\n.internal alloc_it\nalloc_it: ret\n");
    let user = x86_64(&t, "a.s", ".globl entry\n.internal alloc_it\nentry: call alloc_it\n ret\n");
    let main = x86_64(&t, "main.s", ".globl run\nrun: call entry@PLT\n ret\n");
    let archive = t.path("lib.a");
    let ar = Command::new("ar").arg("rcs").arg(&archive).arg(&definer).arg(&user).status().unwrap();
    assert!(ar.success());
    success(&link(&t, true, &[&main, &archive], &["-shared"]));
    let symbols = readelf_stdout(&["-sW"], &t.path("image"));
    assert!(symbols.contains("alloc_it"), "{symbols}");
}
