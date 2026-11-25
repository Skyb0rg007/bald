#![cfg(target_os = "linux")]
//! Round-7 audit of debug information across output formats: what linkers
//! write into `.debug_*` sections for discarded code, compressed and
//! indexed debug sections, and the debug maps consumers read back.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const GNU_LD_244: &str = "/opt/bald-test/binutils-2.44/bin/ld";

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn tools(names: &[&str]) -> bool {
    let missing: Vec<&&str> = names.iter().filter(|t| !have(t)).collect();
    if missing.is_empty() {
        return true;
    }
    eprintln!("skipping: missing {missing:?}");
    false
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|e| panic!("run {what}: {e}"));
    assert!(
        out.status.success(),
        "{what} failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// A directory holding `linker` under `name`, for `gcc -B` / `-fuse-ld`.
fn driver_dir(t: &TestDir, dir: &str, name: &str, linker: &Path) -> PathBuf {
    let path = t.path(dir);
    std::fs::create_dir_all(&path).unwrap();
    let link = path.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(linker, link).expect("symlink linker");
    }
    path
}

fn write(t: &TestDir, name: &str, text: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, text).unwrap();
    path
}

fn compile(t: &TestDir, compiler: &str, source: &Path, object: &str, flags: &[&str]) -> PathBuf {
    let out = t.path(object);
    run_ok(Command::new(compiler).args(flags).arg("-c").arg(source).arg("-o").arg(&out), compiler);
    out
}

fn stdout(command: &mut Command, what: &str) -> String {
    String::from_utf8_lossy(&run_ok(command, what).stdout).into_owned()
}

/// Location-list entries `readelf` decodes as the address pair `[1, 1)`.
fn one_one_entries(image: &Path) -> usize {
    let out = Command::new("readelf").arg("--debug-dump=loc").arg(image).output().expect("run readelf");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| line.contains("0000000000000001 0000000000000001"))
        .count()
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// GNU ld clears a non-allocated section's reference to a discarded
/// (`--gc-sections`, COMDAT) section with BFD's `_bfd_clear_contents`: the
/// field becomes 0, and only in `.debug_ranges` 1, so a DWARF 4 `.debug_loc`
/// entry of a collected function becomes `0, 0` (docs/compatibility.md
/// promises the same: "0, or 1 in `.debug_ranges`"). bald's GNU personality
/// writes 1 into `.debug_loc` as well (LLD's rule): `named_tombstone`,
/// `bald-elf-replace-debug::tombstone` and the `-r` planner all pick 1 for
/// `.debug_loc` regardless of the personality. F1624 recorded this as
/// repaired, but the repair is not in the current tree. `readelf
/// --debug-dump=loc` of gcc `-gdwarf-4 -O1 -ffunction-sections` output
/// linked `--gc-sections` shows each dead function's location list as a run
/// of empty `[1, 1)` entries where GNU ld ends the list, and llvm-dwarfdump
/// --verify reports an extra "invalid DWARF expression" error. Same on
/// AArch64 and RISC-V (shared code). Found comparing GNU ld 2.44 and bald
/// `--gc-sections` links of a two-file C++ program built with gcc -g.
#[test]
fn gnu_debug_loc_tombstone_for_collected_function_is_zero() {
    if !cfg!(target_arch = "x86_64") || !tools(&["gcc", "readelf"]) {
        return;
    }
    let t = TestDir::new();
    let source = write(
        &t,
        "loc.c",
        "__attribute__((noinline)) int dead(int a) { int r = 0; for (int i = 0; i < a; i++) r += i * a; return r + a; }\n\
         __attribute__((noinline)) int live(int a) { int r = 1; for (int i = 0; i < a; i++) r ^= i + a; return r; }\n\
         int main(int c, char **v) { (void)v; return live(c); }\n",
    );
    let object = compile(&t, "gcc", &source, "loc.o", &["-g", "-gdwarf-4", "-O1", "-ffunction-sections"]);
    let link = |dir: &Path, out: &str| {
        let image = t.path(out);
        run_ok(
            Command::new("gcc")
                .env("BALD_CACHE", "0")
                .arg(format!("-B{}/", dir.display()))
                .arg(&object)
                .arg("-Wl,--gc-sections")
                .arg("-o")
                .arg(&image),
            out,
        );
        image
    };
    if Path::new(GNU_LD_244).exists() {
        let reference = link(&driver_dir(&t, "gnu", "ld", Path::new(GNU_LD_244)), "loc.gnu");
        assert_eq!(one_one_entries(&reference), 0, "GNU ld 2.44 writes 0 into .debug_loc");
    }
    let image = link(&driver_dir(&t, "bald", "ld", &bald_executable()), "loc.bald");
    assert_eq!(
        one_one_entries(&image),
        0,
        "bald's GNU personality tombstones .debug_loc with 1 (GNU ld: 0):\n{}",
        stdout(Command::new("readelf").arg("--debug-dump=loc").arg(&image), "readelf")
    );
}

/// `(low, high, cu)` rows of the `.gdb_index` address table.
fn gdb_index_addresses(image: &Path) -> Vec<(u64, u64, u32)> {
    let text = stdout(Command::new("readelf").arg("--debug-dump=gdb_index").arg(image), "readelf");
    let table = text.split("Address table:").nth(1).unwrap_or_default();
    let table = table.split("Symbol table:").next().unwrap_or_default();
    table
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [low, high, cu] = fields.as_slice() else { return None };
            Some((u64::from_str_radix(low, 16).ok()?, u64::from_str_radix(high, 16).ok()?, cu.parse().ok()?))
        })
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// LLD builds `.gdb_index` from the input DWARF and leaves out every
/// address range whose relocation names a discarded section, whatever
/// `-z dead-reloc-in-nonalloc` writes there. bald reads the linked output
/// back instead; F1788's repair taught only the DWARF 4 `.debug_ranges`
/// reader (`traced_ranges`) the configured tombstone. A unit whose
/// `DW_AT_low_pc`/`DW_AT_high_pc` (or DWARF 5 `.debug_addr` index) names a
/// collected function still goes through `dead_address`, which knows only
/// -1/-2, so with `-z dead-reloc-in-nonalloc=.debug_*=0x1000` bald enters
/// `[0x1000, 0x1000+len)` for that unit into the address table. With gcc 13's
/// default DWARF 5 (and clang `-gdwarf-4/-5`) a file whose only function is
/// collected gets such a row, covering bald's `_init` at 0x1000, so gdb maps
/// that code to the wrong compilation unit; LLD 23 lists only `main`'s
/// range. Found while re-checking F1788 with DWARF 5 objects.
#[test]
fn lld_gdb_index_skips_custom_tombstone_low_pc_ranges() {
    if !cfg!(target_arch = "x86_64") || !tools(&["gcc", "readelf"]) {
        return;
    }
    let t = TestDir::new();
    let dead = write(&t, "dead.c", "int dead(int x) { return x * 3; }\n");
    let main = write(&t, "main.c", "int main(int c, char **v) { (void)v; return c; }\n");
    let flags = ["-g", "-gdwarf-5", "-ggnu-pubnames", "-O1", "-ffunction-sections"];
    let objects = [compile(&t, "gcc", &main, "main.o", &flags), compile(&t, "gcc", &dead, "dead.o", &flags)];
    let link = |prefix: &[String], out: &str| {
        let image = t.path(out);
        run_ok(
            Command::new("gcc")
                .env("BALD_CACHE", "0")
                .args(prefix)
                .args(&objects)
                .args(["-Wl,--gdb-index", "-Wl,--gc-sections", "-Wl,-z,dead-reloc-in-nonalloc=.debug_*=0x1000"])
                .arg("-o")
                .arg(&image),
            out,
        );
        gdb_index_addresses(&image)
    };
    let reference = link(&bald_test_support_lld::fuse_ld_lld(), "lld.out");
    assert_eq!(reference.len(), 1, "LLD 23 indexes only main: {reference:x?}");
    let dir = driver_dir(&t, "bald", "ld.lld", &bald_executable());
    let ours = link(&[format!("-B{}/", dir.display()), "-fuse-ld=lld".to_string()], "bald.out");
    let bogus: Vec<_> = ours.iter().filter(|(low, _, _)| *low == 0x1000).collect();
    assert!(bogus.is_empty(), "bald indexes the tombstone address of the collected function: {ours:x?}");
    assert_eq!(ours.len(), reference.len(), "{ours:x?} vs LLD {reference:x?}");
}

/// Number of compilation units llvm-dwarfdump finds in `image`.
fn compile_units(image: &Path) -> usize {
    stdout(Command::new("llvm-dwarfdump").arg("--debug-info").arg(image), "llvm-dwarfdump")
        .lines()
        .filter(|line| line.contains("DW_TAG_compile_unit"))
        .count()
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// With `gcc -g -flto`, lto-wrapper hands the linker one early-debug object
/// per source file (`*.debug.temp.o`: only `.debug_*` sections, with a weak
/// hidden `<file>.<hash>` symbol at the start of `.debug_info`), and the
/// ltrans object's `.debug_info` refers to it (`DW_AT_abstract_origin` and
/// friends via `R_X86_64_32 a.c.<hash>`). Under `--gc-sections` GNU ld drops
/// the debug sections of a file none of whose allocated sections survive,
/// but first marks every section a kept debug section's relocations reach
/// (`_bfd_elf_gc_mark_extra_sections` runs `_bfd_elf_gc_mark` on the debug
/// sections), so the early-debug units stay; LLD keeps all non-allocated
/// sections. bald's GNU personality drops them: the early-debug compile
/// units and their line tables are missing, every reference into them
/// becomes 0, and gdb reports "Dwarf Error: Cannot find DIE" and cannot
/// `ptype` the program's types. Without `--gc-sections`, or with bald's
/// ld.lld personality, the same objects link correctly. Found linking a
/// two-file C++ program with `g++ -O2 -g -flto -Wl,--gc-sections` (the usual
/// distribution LTO build flags).
#[test]
fn gnu_gc_sections_keeps_lto_early_debug_objects() {
    if !cfg!(target_arch = "x86_64") || !tools(&["gcc", "llvm-dwarfdump"]) {
        return;
    }
    let t = TestDir::new();
    let lib = write(
        &t,
        "lib.c",
        "struct point { int x, y; };\n\
         static inline int sum(const struct point *p) { return p->x + p->y; }\n\
         int scaled(int a) { struct point p = { a, a + 1 }; return sum(&p) * 3; }\n",
    );
    let main =
        write(&t, "main.c", "int scaled(int);\nint main(int c, char **v) { (void)v; return scaled(c) & 0x7f; }\n");
    let flags = ["-g", "-O2", "-flto", "-ffunction-sections"];
    let objects = [compile(&t, "gcc", &lib, "lib.o", &flags), compile(&t, "gcc", &main, "main.o", &flags)];
    let link = |dir: &Path, out: &str, gc: bool| {
        let image = t.path(out);
        let mut command = Command::new("gcc");
        command.env("BALD_CACHE", "0").arg(format!("-B{}/", dir.display())).args(flags).args(&objects);
        if gc {
            command.arg("-Wl,--gc-sections");
        }
        run_ok(command.arg("-o").arg(&image), out);
        compile_units(&image)
    };
    let bald = driver_dir(&t, "bald", "ld", &bald_executable());
    let expected = if Path::new(GNU_LD_244).exists() {
        link(&driver_dir(&t, "gnu", "ld", Path::new(GNU_LD_244)), "gnu.out", true)
    } else {
        link(&bald, "nogc.out", false)
    };
    assert!(expected >= 3, "the LTO link should carry early-debug units ({expected} CUs)");
    let ours = link(&bald, "gc.out", true);
    assert_eq!(ours, expected, "bald --gc-sections dropped the early-debug compile units");
}
