#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{available, clang_object, readelf_stdout};
use bald_test_support_lld::{Flavor, reference_lld};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(
        out.status.success(),
        "{what} failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn bald_as(t: &TestDir, name: &str) -> PathBuf {
    let link = t.path(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

/// `(flags, vaddr)` of every PT_LOAD.
fn loads(image: &Path) -> Vec<(String, u64)> {
    readelf_stdout(&["-lW"], image)
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            (f.first() == Some(&"LOAD")).then(|| (f[6..f.len() - 1].join(""), hex(f[2])))
        })
        .collect()
}

const PLT_SEC_SCRIPT: &str = "SECTIONS {\n  . = SIZEOF_HEADERS;\n  .rela.plt : { *(.rela.plt) }\n\
                              .init : { KEEP (*(SORT_NONE(.init))) }\n  .plt : { *(.plt) *(.iplt) }\n\
                              .plt.got : { *(.plt.got) }\n  .plt.sec : { *(.plt.sec) }\n\
                              .text : { *(.text .text.*) }\n  .fini : { KEEP (*(SORT_NONE(.fini))) }\n\
                              etext = .;\n  .rodata : { *(.rodata .rodata.*) }\n  . = ALIGN(0x1000);\n\
                              .data : { *(.data .data.*) }\n}\n";

/// Without IBT (the common case: any object not built with `-fcf-protection`)
/// there is no `.plt.sec`; LLD 23 drops the script's empty `.plt.sec`
/// description, and `.plt` and `.text` share one R+E PT_LOAD. Any empty
/// description of a linker-made code input does the same (a separate `.iplt : {
/// *(.iplt) }` or `.glink : { *(.glink) }`), but `.plt.sec` is in GNU ld's
/// default x86-64 scripts, so every such script link is now affected. The
/// program headers differ from lld's (one more mapping per image). Found
/// linking a clang PIE with GNU ld 2.44's `ld --verbose -pie` script through
/// `-fuse-ld=lld`.
#[test]
fn lld_script_empty_plt_sec_description_does_not_split_the_code_segment() {
    if !available("clang") {
        eprintln!("skipping: clang is missing");
        return;
    }
    let t = TestDir::new();
    let object = clang_object(
        &t.path("call.c"),
        "extern int ext_fn(int);\nint f(int x) { return ext_fn(x) + 1; }\n",
        &["--target=x86_64-linux-gnu", "-O2", "-fPIC", "-fcf-protection=none"],
    );
    std::fs::write(t.path("plt.lds"), PLT_SEC_SCRIPT).unwrap();
    let args = ["-shared", "-Tplt.lds", object.to_str().unwrap()];
    let link = |mut command: Command, out: &str| {
        let image = t.path(out);
        run_ok(command.current_dir(t.path("")).args(args).arg("-o").arg(&image), out);
        loads(&image).into_iter().filter(|(flags, _)| flags.contains('E')).collect::<Vec<_>>()
    };
    let reference = link(reference_lld(Flavor::LdLld), "lib.lld.so");
    assert_eq!(reference.len(), 1, "lld: one executable PT_LOAD: {reference:x?}");
    let mut bald = Command::new(bald_as(&t, "ld.lld"));
    bald.env("BALD_CACHE", "0");
    let got = link(bald, "lib.bald.so");
    assert_eq!(
        got.len(),
        1,
        "LLD drops the script's empty `.plt.sec` and keeps .plt and .text in one R+E PT_LOAD; bald's \
         executable PT_LOADs: {got:x?}"
    );
}

/// `[start, end)` of every FDE in `file`'s `.eh_frame`.
fn fde_ranges(readelf: &str, file: &Path) -> Vec<(u64, u64)> {
    let out = run_ok(Command::new(readelf).arg("--debug-dump=frames").arg(file), readelf);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| line.contains(" FDE "))
        .filter_map(|line| {
            let (start, end) = line.split("pc=").nth(1)?.trim().split_once("..")?;
            Some((u64::from_str_radix(start, 16).ok()?, u64::from_str_radix(end, 16).ok()?))
        })
        .collect()
}

/// `(address, name)` of the local symbols whose name contains `needle`.
fn symbols_containing(readelf: &str, file: &Path, needle: &str) -> Vec<(u64, String)> {
    let out = run_ok(Command::new(readelf).arg("-sW").arg(file), readelf);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            (f.len() == 8 && f[7].contains(needle)).then(|| (hex(f[1]), f[7].to_string()))
        })
        .collect()
}

/// The Go cgo test suite's `stubtest_linux_ppc64le.S`, reduced: `bl sym@notoc`
/// from a function that clobbers r2.
const PPC64_P9NOTOC_CALLS: &str = "\
	.abiversion 2
	.text
	.globl	toc_func
	.type	toc_func, @function
toc_func:
	addis	2,12,.TOC.-toc_func@ha
	addi	2,2,.TOC.-toc_func@l
	.localentry toc_func, .-toc_func
	li	3,7
	blr
	.size	toc_func, .-toc_func
	.globl	notoc_func
	.type	notoc_func, @function
notoc_func:
	mflr	0
	std	0,16(1)
	stdu	1,-32(1)
	std	2,24(1)
	li	2,0
	bl	toc_func@notoc
	bl	random@notoc
	li	3,0
	ld	2,24(1)
	addi	1,1,32
	ld	0,16(1)
	mtlr	0
	blr
	.size	notoc_func, .-notoc_func
	.section .note.GNU-stack,\"\",@progbits
";

/// A `R_PPC64_REL24_P9NOTOC` call cannot use Power10 pc-relative loads, so both
/// linkers write stubs that find their own address with `bl`/`bcl`, clobbering
/// LR: GNU ld's `<grp>.long_branch.toc_func` and `<grp>.plt_call.random`,
/// bald's `long_branch.toc_func` and `plt_call.random.notoc` (`mflr r0; bl
/// <tail>; ...; mtlr r0`). GNU ld's default `--ld-generated-unwind-info` covers
/// its stubs with an FDE; bald's FDEs cover neither of its stubs (only the
/// resolver's 0x50 bytes of `.glink` and the functions), so libgcc's
/// `_Unwind_Backtrace`, gdb and perf interrupting a PC inside a stub find no
/// CFI, or take the clobbered LR as the return address.
#[test]
fn ppc64le_p9notoc_call_stubs_have_unwind_fdes() {
    let (gcc, readelf) = ("powerpc64le-linux-gnu-gcc", "powerpc64le-linux-gnu-readelf");
    if !available(gcc) || !available(readelf) || !Path::new("/usr/powerpc64le-linux-gnu").is_dir() {
        eprintln!("skipping: no powerpc64le cross toolchain");
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("s.s"), PPC64_P9NOTOC_CALLS).unwrap();
    std::fs::write(
        t.path("m.c"),
        "#include <stdio.h>\nint notoc_func(void);\nint main(void){ printf(\"r=%d\\n\", notoc_func()); return 0; }\n",
    )
    .unwrap();
    run_ok(Command::new(gcc).current_dir(t.path("")).args(["-c", "s.s", "-o", "s.o"]), "as");
    let relocs = run_ok(Command::new(readelf).arg("-rW").arg(t.path("s.o")), "readelf");
    if !String::from_utf8_lossy(&relocs.stdout).contains("R_PPC64_REL24_P9NOTOC") {
        eprintln!("skipping: this assembler does not emit R_PPC64_REL24_P9NOTOC");
        return;
    }
    run_ok(Command::new(gcc).current_dir(t.path("")).args(["-O2", "-c", "m.c", "-o", "m.o"]), "cc");
    let uncovered = |file: &Path| {
        let fdes = fde_ranges(readelf, file);
        let mut stubs = symbols_containing(readelf, file, "long_branch.toc_func");
        // bald also writes a TOC-saving `plt_call.random` (no LR use) beside
        // the NOTOC one; GNU ld writes only the latter.
        let plt = symbols_containing(readelf, file, "plt_call.random");
        let notoc = plt.iter().any(|(_, name)| name.ends_with(".notoc"));
        stubs.extend(plt.into_iter().filter(|(_, name)| !notoc || name.ends_with(".notoc")));
        assert!(stubs.len() >= 2, "{}: stub symbols {stubs:?}", file.display());
        stubs
            .into_iter()
            .filter(|(address, _)| !fdes.iter().any(|&(start, end)| start <= *address && *address < end))
            .map(|(address, name)| format!("{name} at {address:#x}"))
            .collect::<Vec<_>>()
    };
    let gnu = t.path("gnu");
    run_ok(Command::new(gcc).current_dir(t.path("")).args(["m.o", "s.o", "-o"]).arg(&gnu), "GNU ld");
    let reference = uncovered(&gnu);
    assert!(reference.is_empty(), "GNU ld describes its P9 NOTOC stubs: {reference:?}");
    bald_as(&t, "ld");
    let app = t.path("app");
    run_ok(
        Command::new(gcc)
            .env("BALD_CACHE", "0")
            .current_dir(t.path(""))
            .arg(format!("-B{}/", t.path("").display()))
            .args(["m.o", "s.o", "-o"])
            .arg(&app),
        "bald",
    );
    let missing = uncovered(&app);
    assert!(
        missing.is_empty(),
        "GNU ld's --ld-generated-unwind-info gives its LR-clobbering P9 NOTOC stubs an FDE; bald's stubs \
         {missing:?} are covered by none of its FDEs {:x?}",
        fde_ranges(readelf, &app)
    );
}

/// Names among `functions` in address order, from `llvm-nm -n`.
fn function_order(image: &Path, functions: &[&str]) -> Vec<String> {
    let out = run_ok(Command::new("llvm-nm").arg("-n").arg(image), "llvm-nm");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.split_whitespace().nth(2))
        .filter(|name| functions.contains(name))
        .map(str::to_owned)
        .collect()
}

/// The order file's symbols come first, and the call-graph clustering still
/// orders the rest (`_cold3 _cold2` then `_main _hot_mid _hot_leaf` then
/// `_cold1`); only `--no-call-graph-profile-sort` turns it off.
#[test]
fn ld64_lld_order_file_keeps_call_graph_profile_sort_for_the_rest() {
    if !available("llvm-mc") || !available("llvm-nm") {
        eprintln!("skipping: llvm-mc or llvm-nm missing");
        return;
    }
    let t = TestDir::new();
    std::fs::create_dir_all(t.path("sdk/usr/lib")).unwrap();
    std::fs::write(
        t.path("sdk/usr/lib/libSystem.tbd"),
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n\
         install-name: '/usr/lib/libSystem.B.dylib'\ncurrent-version: 1319\n\
         exports:\n  - targets: [ arm64-macos ]\n    symbols: [ _puts, dyld_stub_binder ]\n...\n",
    )
    .unwrap();
    let functions = ["_cold1", "_hot_leaf", "_cold2", "_hot_mid", "_cold3", "_main"];
    let mut source = String::from(".section __TEXT,__text,regular,pure_instructions\n");
    for name in functions {
        source.push_str(&format!(".globl {name}\n.p2align 2\n{name}:\n  nop\n  nop\n  ret\n"));
    }
    source.push_str(
        ".subsections_via_symbols\n\
         .cg_profile _hot_mid, _hot_leaf, 9999901\n.cg_profile _main, _hot_mid, 50001\n",
    );
    std::fs::write(t.path("p.s"), source).unwrap();
    run_ok(
        Command::new("llvm-mc").current_dir(t.path("")).args([
            "-triple=arm64-apple-macos13",
            "-filetype=obj",
            "p.s",
            "-o",
            "p.o",
        ]),
        "llvm-mc",
    );
    std::fs::write(t.path("order.txt"), "_cold3\n_cold2\n").unwrap();
    let args = [
        "-arch",
        "arm64",
        "-platform_version",
        "macos",
        "13",
        "13",
        "-syslibroot",
        "sdk",
        "-lSystem",
        "-order_file",
        "order.txt",
        "p.o",
        "-o",
    ];
    let link = |mut command: Command, out: &str| {
        run_ok(command.current_dir(t.path("")).args(args).arg(out), out);
        function_order(&t.path(out), &functions)
    };
    let reference = link(reference_lld(Flavor::Ld64Lld), "ref");
    assert_eq!(
        reference,
        ["_cold3", "_cold2", "_main", "_hot_mid", "_hot_leaf", "_cold1"],
        "reference ld64.lld changed its order"
    );
    let mut bald = Command::new(bald_as(&t, "ld64.lld"));
    bald.env("BALD_CACHE", "0");
    let got = link(bald, "bald");
    assert_eq!(got, reference, "ld64.lld orders the functions the order file leaves by the call-graph profile");
    // Explicit atoms remove their incident profile edges before clustering.
    // Qualified entries, repeated names, empty and full prefixes use the same rule.
    for order in [
        "_hot_mid\n",
        "_hot_leaf\n_cold3\n",
        "p.o:_hot_mid\n_hot_mid\n",
        "",
        "_main\n_cold3\n_cold2\n_cold1\n_hot_leaf\n_hot_mid\n",
    ] {
        std::fs::write(t.path("order.txt"), order).unwrap();
        let reference = link(reference_lld(Flavor::Ld64Lld), "ref-extra");
        let mut bald = Command::new(bald_as(&t, "ld64.lld"));
        bald.env("BALD_CACHE", "0");
        assert_eq!(link(bald, "bald-extra"), reference, "order file {order:?}");
    }
}

/// The third LLD driver was left out. ld64.lld 23 applies
/// `--thinlto-object-suffix-replace=OLD;NEW` to an archive member's path before
/// naming its module, so `member.o` of `libm.a` becomes
/// `libm.a(member.native.o)104` in the index-only list, in
/// `main.native.o.imports` and in the per-module
/// `<module>.thinlto.bc`/`.imports` file names.
#[test]
fn ld64_lld_thinlto_index_only_suffix_replace_renames_archive_members() {
    if !available("clang") || !available("llvm-ar") {
        eprintln!("skipping: clang or llvm-ar missing");
        return;
    }
    let t = TestDir::new();
    std::fs::create_dir_all(t.path("sdk/usr/lib")).unwrap();
    std::fs::write(
        t.path("sdk/usr/lib/libSystem.tbd"),
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n\
         install-name: '/usr/lib/libSystem.B.dylib'\ncurrent-version: 1319\n\
         exports:\n  - targets: [ arm64-macos ]\n    symbols: [ dyld_stub_binder ]\n...\n",
    )
    .unwrap();
    std::fs::write(t.path("main.c"), "int member(int);\nint main(int c, char **v) { (void)v; return member(c); }\n")
        .unwrap();
    std::fs::write(t.path("member.c"), "int member(int x) { return x - 1; }\n").unwrap();
    for name in ["main", "member"] {
        run_ok(
            Command::new("clang")
                .current_dir(t.path(""))
                .args(["--target=arm64-apple-macos13", "-O2", "-flto=thin", "-c"])
                .arg(format!("{name}.c"))
                .arg("-o")
                .arg(format!("{name}.o")),
            "clang",
        );
    }
    run_ok(Command::new("llvm-ar").current_dir(t.path("")).args(["rcs", "libm.a", "member.o"]), "llvm-ar");
    let side_files = || -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(t.path(""))
            .unwrap()
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| name.ends_with(".thinlto.bc") || name.ends_with(".imports"))
            .collect();
        names.sort();
        names
    };
    let link = |mut command: Command| {
        for name in side_files() {
            std::fs::remove_file(t.path(&name)).unwrap();
        }
        run_ok(
            command.current_dir(t.path("")).args([
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "13",
                "13",
                "-syslibroot",
                "sdk",
                "-lSystem",
                "--thinlto-index-only=list.txt",
                "--thinlto-emit-imports-files",
                "--thinlto-object-suffix-replace=.o;.native.o",
                "main.o",
                "libm.a",
                "-o",
                "out",
            ]),
            "ld64.lld",
        );
        let list = std::fs::read_to_string(t.path("list.txt")).unwrap();
        let imports = std::fs::read_to_string(t.path("main.native.o.imports")).unwrap_or_default();
        (list, imports, side_files())
    };
    let reference = link(reference_lld(Flavor::Ld64Lld));
    assert!(reference.0.contains("libm.a(member.native.o)"), "reference ld64.lld changed its naming: {}", reference.0);
    let mut command = Command::new(bald_as(&t, "ld64.lld"));
    command.env("BALD_CACHE", "0");
    let bald = link(command);
    assert_eq!(bald.0, reference.0, "index-only object list differs from ld64.lld 23");
    assert_eq!(bald.1, reference.1, "main.native.o.imports differs from ld64.lld 23");
    assert_eq!(bald.2, reference.2, "per-module index/imports file names differ from ld64.lld 23");
}

/// An object made from a binary blob has `e_flags` 0 (no EABI version, no float
/// ABI) and a lone `.data`. LLD 23 does not check ARM `e_flags` at all, and GNU
/// ld merges flags only from objects that contain code, so both link the blob
/// into an EABI5 hard-float program (which prints the blob under qemu).
#[test]
fn arm_binary_blob_object_without_eabi_flags_links() {
    if !available("clang") || !available("llvm-objcopy") {
        eprintln!("skipping: clang or llvm-objcopy missing");
        return;
    }
    let t = TestDir::new();
    let main = clang_object(
        &t.path("m.c"),
        "extern char _binary_blob_txt_start[];\nchar *blob(void) { return _binary_blob_txt_start; }\n\
         void _start(void) { blob(); for (;;) {} }\n",
        &["--target=armv7-linux-gnueabihf", "-O2"],
    );
    std::fs::write(t.path("blob.txt"), "hello\n").unwrap();
    run_ok(
        Command::new("llvm-objcopy").current_dir(t.path("")).args([
            "-I",
            "binary",
            "-O",
            "elf32-littlearm",
            "blob.txt",
            "blob.o",
        ]),
        "llvm-objcopy",
    );
    let args = ["-m", "armelf_linux_eabi", main.to_str().unwrap(), "blob.o", "-o"];
    run_ok(reference_lld(Flavor::LdLld).current_dir(t.path("")).args(args).arg("ref.out"), "reference ld.lld");
    let mut refused = Vec::new();
    for personality in ["ld.lld", "ld"] {
        let out = Command::new(bald_as(&t, personality))
            .env("BALD_CACHE", "0")
            .current_dir(t.path(""))
            .args(args)
            .arg(format!("{personality}.out"))
            .output()
            .unwrap();
        if !out.status.success() {
            refused.push(format!("{personality}: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
    }
    assert!(
        refused.is_empty(),
        "LLD 23 and GNU ld link an ARM binary-blob object (e_flags 0, data only) into an EABI5 program; \
         bald refuses:\n{}",
        refused.join("\n")
    );
}
