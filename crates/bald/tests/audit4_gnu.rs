#![cfg(target_os = "linux")]
//! Round-4 audit of bald's GNU-ld personality on ELF, driven the way gcc
//! drives it (`gcc -B<dir with an ld symlink>`), checked against GNU ld 2.44
//! (x86-64 native, AArch64 and RISC-V cross builds). Expected values are
//! GNU ld 2.44's, hard-coded.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn tools(cc: &str) -> bool {
    let ok = [cc, "llvm-readelf", "llvm-objcopy"].iter().all(|t| have(t));
    if !ok {
        eprintln!("skipping: {cc}, llvm-readelf or llvm-objcopy missing");
    }
    ok
}

/// A directory holding bald as `ld` (and as `<triple>-ld`), for `gcc -B`.
fn driver_dir(t: &TestDir) -> PathBuf {
    let dir = t.path("bald-bin");
    if !dir.exists() {
        std::fs::create_dir(&dir).unwrap();
        for name in ["ld", "aarch64-linux-gnu-ld", "riscv64-linux-gnu-ld"] {
            std::os::unix::fs::symlink(bald_executable(), dir.join(name)).expect("symlink bald");
        }
    }
    dir
}

/// Compile `source` and link it with `cc -B<bald>`, adding `args`.
fn gcc_link(t: &TestDir, cc: &str, name: &str, source: &str, args: &[&str]) -> (PathBuf, Output) {
    let src = t.path(&format!("{name}.c"));
    std::fs::write(&src, source).unwrap();
    let image = t.path(name);
    let out = Command::new(cc)
        .env("BALD_CACHE", "0")
        .arg(format!("-B{}/", driver_dir(t).display()))
        .arg("-O2")
        .arg(&src)
        .args(args)
        .arg("-o")
        .arg(&image)
        .output()
        .expect("run compiler driver");
    (image, out)
}

fn gcc_link_ok(t: &TestDir, cc: &str, name: &str, source: &str, args: &[&str]) -> PathBuf {
    let (image, out) = gcc_link(t, cc, name, source, args);
    assert!(out.status.success(), "{cc} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    image
}

fn readelf(args: &[&str], image: &Path) -> String {
    let out = Command::new("llvm-readelf").args(args).arg(image).output().expect("run llvm-readelf");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The raw bytes of section `name`, or `None` when the image has none.
fn section_bytes(t: &TestDir, image: &Path, name: &str) -> Option<Vec<u8>> {
    let dump = t.path("section.bin");
    let _ = std::fs::remove_file(&dump);
    let out = Command::new("llvm-objcopy")
        .arg(format!("--dump-section={name}={}", dump.display()))
        .arg(image)
        .arg(t.path("objcopy-scratch"))
        .output()
        .expect("run llvm-objcopy");
    out.status.success().then(|| std::fs::read(&dump).unwrap())
}

/// `(flags, vaddr, memsz)` of every PT_LOAD.
fn loads(image: &Path) -> Vec<(String, u64, u64)> {
    readelf(&["-lW"], image)
        .lines()
        .filter(|l| l.trim_start().starts_with("LOAD "))
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
            (f[6..f.len() - 1].concat(), hex(f[2]), hex(f[5]))
        })
        .collect()
}

fn section_addr(image: &Path, name: &str) -> u64 {
    readelf(&["-SW"], image)
        .lines()
        .find_map(|l| {
            let rest = l.trim_start().strip_prefix('[')?;
            let f: Vec<&str> = rest.split_once(']')?.1.split_whitespace().collect();
            (f.first() == Some(&name)).then(|| u64::from_str_radix(f[2], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("no section {name} in {}", image.display()))
}

const CONST_DATA: &str = "#include <stdio.h>\n\
    static const char table[64] = \"read-only table\";\n\
    int main(int c, char **v) { (void)v; puts(table + (c > 5)); return 0; }\n";

/// Severity: wrong-output. Input: compiler-generated.
///
/// GNU ld 2.43 added `--rosegment`/`--no-rosegment` with its own meaning:
/// under `-z separate-code` (the x86-64 default) `--no-rosegment` asks for
/// the two read-only segments GNU ld creates anyway ("create two read-only
/// segments (default)"), so GNU ld 2.44 maps `.rodata`, `.eh_frame`,
/// `.dynsym` and `.rela.dyn` exactly as without the option: R, R+X (code
/// only), R, RW. bald gives the option lld's meaning in the GNU personality
/// too and folds the dynamic tables, `.rodata` and `.eh_frame` into the R+X
/// code segment, so a build that passes `-Wl,--no-rosegment` (kept from an
/// lld configuration, which GNU ld 2.43+ accepts silently) gets executable
/// read-only data — more ROP gadget surface and a different W^X/NX profile
/// than the reference. docs/compatibility.md and
/// tests/elf/layout_control.rs (`read_only_loads_without_code_stay_non_executable`)
/// claim GNU ld merges here; GNU ld 2.44 does not.
#[test]
fn gnu_no_rosegment_keeps_read_only_data_out_of_the_code_segment() {
    if !tools("gcc") || !bald_test_support_base::elf_core::elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let image = gcc_link_ok(&t, "gcc", "norosegment", CONST_DATA, &["-Wl,--no-rosegment"]);
    let segs = loads(&image);
    for name in [".rodata", ".eh_frame", ".dynsym"] {
        let addr = section_addr(&image, name);
        let (flags, ..) = segs
            .iter()
            .find(|(_, vaddr, memsz)| *vaddr <= addr && addr < vaddr + memsz)
            .unwrap_or_else(|| panic!("{name} outside every LOAD: {segs:x?}"));
        assert_eq!(flags, "R", "{name} is mapped {flags} (GNU ld 2.44: R); LOADs {segs:x?}");
    }
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// GNU ld (2.41+) decodes `%[comma]`, `%[lbrace]`, `%[rbrace]`, ... and
/// `%XX` escapes in `--package-metadata` before validating the JSON. That
/// encoding exists for compiler drivers: `-Wl,` splits its argument at
/// commas, so a package-notes JSON object (systemd's `.note.package`
/// spec, as distro build flags pass it) can only reach the linker as
/// `-Wl,--package-metadata={"type":"deb"%[comma]"os":"debian"}`. GNU ld
/// 2.44 writes `{"type":"deb","os":"debian"}` into `.note.package`. bald
/// decodes escapes only in the ld.lld personality; in GNU mode it warns
/// "not valid JSON; ignoring" and writes no note, so systemd-coredump and
/// other consumers cannot identify the package that crashed.
#[test]
fn gnu_package_metadata_decodes_driver_safe_escapes() {
    if !tools("gcc") || !bald_test_support_base::elf_core::elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let image = gcc_link_ok(
        &t,
        "gcc",
        "pkgnote",
        CONST_DATA,
        &[r#"-Wl,--package-metadata={"type":"deb"%[comma]"os":"debian"%[comma]"name":"%[lbrace]x%7D"}"#],
    );
    let note = section_bytes(&t, &image, ".note.package").expect(".note.package missing (GNU ld 2.44 writes one)");
    let desc = &note[12 + 4..];
    let json = String::from_utf8_lossy(desc);
    assert_eq!(json.trim_end_matches('\0'), r#"{"type":"deb","os":"debian","name":"{x}"}"#, "descriptor {json:?}");
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// GNU ld 2.44 implements `-z memory-seal` for every ELF target: the output's
/// `.note.gnu.property` carries GNU_PROPERTY_MEMORY_SEAL (pr_type 3, no
/// data), which asks the loader to mseal() the object's mappings after
/// relocation (`-z nomemory-seal` drops it). bald accepts the option with
/// "warning: -z memory-seal ignored" and writes no such property, so the
/// hardening request silently disappears from executables and libraries.
#[test]
fn gnu_memory_seal_writes_the_memory_seal_property() {
    if !tools("gcc") || !bald_test_support_base::elf_core::elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    for (name, extra) in [("seal-exe", &[][..]), ("seal-so", &["-shared", "-fPIC"][..])] {
        let mut args = vec!["-Wl,-z,memory-seal"];
        args.extend_from_slice(extra);
        let image = gcc_link_ok(&t, "gcc", name, CONST_DATA, &args);
        let notes = section_bytes(&t, &image, ".note.gnu.property").expect("no .note.gnu.property");
        // Walk the NT_GNU_PROPERTY_TYPE_0 descriptor (8-byte aligned entries).
        let desc = &notes[16..];
        let mut at = 0;
        let mut types = Vec::new();
        while at + 8 <= desc.len() {
            let pr_type = u32::from_le_bytes(desc[at..at + 4].try_into().unwrap());
            let size = u32::from_le_bytes(desc[at + 4..at + 8].try_into().unwrap()) as usize;
            types.push(pr_type);
            at += 8 + size.div_ceil(8) * 8;
        }
        assert!(types.contains(&3), "{name}: no GNU_PROPERTY_MEMORY_SEAL; property types {types:x?}");
    }
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// Ubuntu's gcc (and any gcc given `-fcf-protection`) marks objects IBT, so
/// every x86-64 dynamic executable gets an IBT PLT. GNU ld 2.44 lays it out
/// as `.plt` + `.plt.sec` (+ `.plt.got`), a format BFD's
/// `get_synthetic_symtab` recognises: `objdump -d` names each stub
/// `<puts@plt>` and labels every call, and gdb's minimal symbols contain
/// `puts@plt`/`lib_work@plt`, so `break lib_work` before `run` resolves and
/// stepping and `disassemble` name the stubs. bald writes a mold-style IBT
/// PLT (one `.plt`, `endbr64; mov $n,%r11d; jmp *slot` entries) and, unlike
/// mold, adds no `name$plt` symbols, so binutils sees anonymous code: no
/// `@plt` labels at all and gdb answers `Function "lib_work" not defined`
/// before the library is loaded. Without IBT (`-fcf-protection=none`)
/// bald's classic PLT is recognised and objdump names all stubs, as it does
/// for bald's AArch64 and RISC-V PLTs.
#[test]
fn gnu_ibt_plt_stubs_are_recognised_by_binutils() {
    if !tools("gcc") || !have("objdump") || !bald_test_support_base::elf_core::elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let source = "#include <stdio.h>\n#include <stdlib.h>\n\
        int main(int c, char **v) { char *p = malloc(c + 8); p[0] = 0; puts(v[0]); free(p); return 0; }\n";
    // Keep all three intended imports: GCC otherwise eliminates the allocation
    // and free as an unused builtin pair at -O2. Explicitly request IBT too:
    // host startup objects may lack the property and clear its AND merge.
    let image = gcc_link_ok(
        &t,
        "gcc",
        "ibtplt",
        source,
        &["-fcf-protection=full", "-fno-builtin-malloc", "-fno-builtin-free", "-Wl,-z,ibt"],
    );
    let notes = readelf(&["-n"], &image);
    assert!(notes.contains("IBT"), "output is not IBT-marked:\n{notes}");
    let out = Command::new("objdump").arg("-d").arg(&image).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    for stub in ["<puts@plt>:", "<malloc@plt>:", "<free@plt>:"] {
        assert!(text.contains(stub), "objdump -d finds no {stub} stub (GNU ld 2.44 output has it)");
    }
}
