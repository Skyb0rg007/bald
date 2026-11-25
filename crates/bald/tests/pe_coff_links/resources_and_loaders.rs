#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, has, readobj, run};
use std::path::{Path, PathBuf};
use std::process::Command;

/// GNU ld 2.44 for x86_64 MinGW, the GNU personality's reference.
const GNU_LD: &str = "/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld";

fn tools(extra: &[&str]) -> bool {
    for tool in ["llvm-mc", "llvm-readobj"].iter().chain(extra) {
        if !has(tool) {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

fn bald_as(t: &P, name: &str) -> Command {
    let link = t.path(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    let mut command = Command::new(link);
    command.env("BALD_CACHE", "0");
    command
}

/// (name, virtual address, discardable) of each section header, in header
/// order.
fn sections(image: &Path) -> Vec<(String, u64, bool)> {
    let dump = readobj(&["--sections"], image);
    let mut out = Vec::new();
    for block in dump.split("Section {").skip(1) {
        let field = |key: &str| {
            block.lines().map(str::trim).find_map(|line| line.strip_prefix(key)).unwrap_or_default().to_string()
        };
        let name = field("Name: ").split_whitespace().next().unwrap_or_default().to_string();
        let address = u64::from_str_radix(field("VirtualAddress: ").trim_start_matches("0x"), 16).unwrap();
        out.push((name, address, block.contains("IMAGE_SCN_MEM_DISCARDABLE")));
    }
    out
}

/// Non-discardable sections other than `.reloc` that sit above `.rsrc`.
fn mapped_after_rsrc(image: &Path) -> Vec<String> {
    let all = sections(image);
    let rsrc = all.iter().find(|(name, ..)| name == ".rsrc").map(|&(_, address, _)| address);
    let rsrc = rsrc.unwrap_or_else(|| panic!("{} has no .rsrc: {all:?}", image.display()));
    all.into_iter()
        .filter(|(name, address, discardable)| *address > rsrc && !discardable && name != ".reloc")
        .map(|(name, ..)| name)
        .collect()
}

/// GNU ld 2.44's PE script places `.rsrc` after every other mapped section,
/// right before `.reloc` (`.text .data .rdata .pdata .xdata .bss .idata .tls
/// .rsrc .reloc` for a gcc-driven link), and LLD sorts `.rsrc` last among the
/// non-discardable sections for the same reason: Win32
/// `UpdateResource`/`EndUpdateResource` (used by rcedit, electron-builder,
/// installers and signing pipelines to stamp icons and version data) grows
/// `.rsrc` in place and moves whatever lies after it, which code addressing
/// those sections RIP-relatively cannot follow.
#[test]
fn gnu_resource_section_is_the_last_mapped_section() {
    if !tools(&["x86_64-w64-mingw32-windres"]) {
        return;
    }
    let t = P::new();
    let start = t.assemble(
        "start",
        "x86_64-w64-mingw32",
        "\t.text\n\t.globl start\nstart:\n\tmovl counter(%rip), %eax\n\taddl initialized(%rip), %eax\n\tretq\n\
         \t.bss\n\t.globl counter\n\t.p2align 2\ncounter:\n\t.zero 4\n\
         \t.data\n\t.globl initialized\n\t.p2align 2\ninitialized:\n\t.long 1\n",
    );
    let rc = t.path("app.rc");
    std::fs::write(&rc, "1 RCDATA { \"abc\" }\n").unwrap();
    let resource = t.path("app.o");
    run(Command::new("x86_64-w64-mingw32-windres").arg(&rc).arg("-o").arg(&resource));
    let mut linkers: Vec<(&str, Command)> = vec![("bald", bald_as(&t, "x86_64-w64-mingw32-ld"))];
    if Path::new(GNU_LD).exists() {
        linkers.insert(0, ("gnu", Command::new(GNU_LD)));
    }
    for (linker, mut command) in linkers {
        let image: PathBuf = t.path(&format!("{linker}.exe"));
        run(command.args(["-m", "i386pep", "-e", "start", "-o"]).arg(&image).arg(&start).arg(&resource));
        assert_eq!(
            mapped_after_rsrc(&image),
            Vec::<String>::new(),
            "{linker}: mapped sections after .rsrc ({:?})",
            sections(&image)
        );
    }
}

/// LLD 23 (`Writer::createRuntimePseudoRelocs`) only checks that the symbol
/// table knows `_pei386_runtime_relocator`: a lazy archive definition satisfies
/// it, nothing is pulled, and the image is written (the program prints its
/// output under Wine). It errors only when no input knows the name.
#[test]
fn lld_mingw_pseudo_relocations_accept_a_lazy_relocator() {
    if !tools(&[]) {
        return;
    }
    let t = P::new();
    let dll = t.assemble(
        "lib",
        "x86_64-w64-mingw32",
        "\t.data\n\t.globl dv\ndv:\n\t.long 3\n\t.text\n\t.globl DllMainCRTStartup\nDllMainCRTStartup:\n\tmovl $1, %eax\n\tretq\n",
    );
    let user =
        t.assemble("user", "x86_64-w64-mingw32", "\t.text\n\t.globl start\nstart:\n\tmovl dv(%rip), %eax\n\tretq\n");
    let relocator = t.assemble(
        "pseudo-reloc",
        "x86_64-w64-mingw32",
        "\t.text\n\t.globl _pei386_runtime_relocator\n_pei386_runtime_relocator:\n\tretq\n",
    );
    let archive = t.llvm_ar("libmingw32.a", &[&relocator]);
    let implib = t.path("libfoo.dll.a");
    run(bald_as(&t, "ld.lld")
        .args(["-m", "i386pep", "--shared", "-e", "DllMainCRTStartup", "-o"])
        .arg(t.path("foo.dll"))
        .arg("--out-implib")
        .arg(&implib)
        .arg(&dll));
    let image = t.path("x.exe");
    let output = bald_as(&t, "ld.lld")
        .args(["-m", "i386pep", "-e", "start", "-o"])
        .arg(&image)
        .arg(&user)
        .arg(&implib)
        .arg(&archive)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "ld.lld personality refused the link: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(readobj(&["--coff-imports"], &image).contains("Symbol: dv"), "dv is not auto-imported");
}
