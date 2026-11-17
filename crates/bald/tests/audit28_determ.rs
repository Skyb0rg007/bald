//! Round-28 audit of output determinism and reproducibility: repeated links
//! of a generated C++ corpus (COMDAT templates, ICF twins, archives, GCC LTO,
//! Clang LTO/ThinLTO, `--gdb-index`, split DWARF, maps, PDBs) at different
//! thread counts, CPU masks, working directories and cache states, in every
//! personality, compared byte for byte with what GNU ld 2.44, gold and LLD 23
//! keep stable.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use std::path::{Path, PathBuf};
use std::process::Command;

const GNU_PE_LD: &str = "/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld";
fn mingw_gcc_lib() -> PathBuf {
    if let Some(directory) = std::env::var_os("BALD_MINGW_GCC_LIB") {
        return PathBuf::from(directory);
    }
    if let Ok(output) = Command::new("x86_64-w64-mingw32-gcc").arg("-print-file-name=liblto_plugin.so").output()
        && output.status.success()
        && let Ok(path) = String::from_utf8(output.stdout)
    {
        let plugin = PathBuf::from(path.trim());
        if plugin.is_file()
            && let Some(directory) = plugin.parent()
        {
            return directory.to_path_buf();
        }
    }
    PathBuf::from("/usr/lib/gcc/x86_64-w64-mingw32/13-win32")
}
fn gnu_pe_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_PE_LD").map_or_else(|| PathBuf::from(GNU_PE_LD), PathBuf::from)
}

fn have(tool: &str) -> bool {
    let found = Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success());
    if !found {
        eprintln!("skipping: {tool} missing");
    }
    found
}

/// A directory holding bald as `ld`, for `gcc -B`.
fn gnu_ld_dir(t: &TestDir) -> PathBuf {
    let dir = t.path("bin");
    std::fs::create_dir_all(&dir).unwrap();
    let ld = dir.join("ld");
    if !ld.exists() {
        std::os::unix::fs::symlink(bald_executable(), &ld).unwrap();
    }
    dir
}

fn mingw_object(t: &TestDir, name: &str, source: &str) -> PathBuf {
    let src = t.path(&format!("{name}.c"));
    std::fs::write(&src, source).unwrap();
    let object = t.path(&format!("{name}.o"));
    output_ok(
        Command::new("x86_64-w64-mingw32-gcc").args(["-O1", "-g", "-c"]).arg(&src).arg("-o").arg(&object),
        "x86_64-w64-mingw32-gcc",
    );
    object
}

/// Severity: rejection. Input: compiler-generated.
///
/// `gcc -flto -g` links (and any link with an object that holds only debug
/// sections, such as a header-only TU or GCC's LTO early-debug object
/// `*.debug.temp.o`) with `--icf=all --gc-sections`, the combination
/// projects use with gold and that bald's GNU personality documents. gold
/// links the program and it runs. Bald fails with the internal consistency
/// check `error[malformed-input]: merge inputs changed after ICF`: on the
/// serial (small-link) binning path, the merge inputs the ICF/GC prescan
/// deduplicated differ from those binning collects once the debug-only
/// object's merge sections are seen, and the serial path turns that into an
/// error where the parallel path only skips the prescanned GC result.
/// Reproducible-build matrix: every GCC LTO + `--icf=all --gc-sections`
/// configuration of the corpus failed the same way. Likely crate:
/// bald-layout-bin-core (serial branch of the merge-preparation match).
#[test]
fn gnu_icf_and_gc_sections_accept_gcc_lto_early_debug_objects() {
    if !have("gcc") || !have("ld.gold") {
        return;
    }
    let t = TestDir::new();
    let src = t.path("a.c");
    std::fs::write(
        &src,
        "#include <stdio.h>\n\
         __attribute__((noinline)) int f1(int x) { return x * 3 + 7; }\n\
         __attribute__((noinline)) int f2(int x) { return x * 3 + 7; }\n\
         int main(int c, char **v) { printf(\"%d %s\\n\", f1(c) + f2(c), \"hi\"); return 0; }\n",
    )
    .unwrap();
    let object = t.path("a.o");
    output_ok(Command::new("gcc").args(["-O2", "-g", "-flto", "-c"]).arg(&src).arg("-o").arg(&object), "gcc -flto");
    let link = |out: &str, how: &[&str]| {
        let exe = t.path(out);
        let output = Command::new("gcc")
            .args(how)
            .args(["-flto", "-g", "-o"])
            .arg(&exe)
            .arg(&object)
            .arg("-Wl,--icf=all,--gc-sections")
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        (exe, output)
    };
    let (gold, output) = link("gold", &["-fuse-ld=gold"]);
    assert!(output.status.success(), "gold: {}", String::from_utf8_lossy(&output.stderr));
    let want = output_ok(&mut Command::new(&gold), "gold program").stdout;
    let bin = gnu_ld_dir(&t);
    let (exe, output) = link("bald", &[&format!("-B{}", bin.display())]);
    assert!(output.status.success(), "bald: {}", String::from_utf8_lossy(&output.stderr));
    let got = output_ok(&mut Command::new(&exe), "bald program").stdout;
    assert_eq!(String::from_utf8_lossy(&got), String::from_utf8_lossy(&want));
}

/// The bytes of a written PDB.
fn pdb_bytes(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// Every MinGW gcc link passes collect2's `-plugin liblto_plugin.so
/// -plugin-opt=-fresolution=/tmp/ccXXXXXX.res`, with a fresh random temp
/// name each time. GNU ld 2.44's `--pdb` writes the `* Linker *` module's
/// `S_ENVBLOCK` with `cwd`, `exe` and `pdb` only, and lld's MinGW driver
/// drops the plugin options before lld-link records its `cmd`, so with
/// both references two identical builds produce identical PDBs. Bald's GNU
/// personality records the raw GNU command line as `cmd`, plugin options
/// included, so every `x86_64-w64-mingw32-gcc ... -Wl,--pdb=` build writes
/// a different PDB (reproducible-build checks and PDB caches see a change
/// on every rebuild). Likely crate: bald-pe-driver-finish
/// (`lld_options::pdb_environment`).
#[test]
fn gnu_pe_pdb_does_not_record_the_gcc_resolution_temp_file() {
    if !have("x86_64-w64-mingw32-gcc") || !gnu_pe_ld().exists() {
        eprintln!("skipping: MinGW gcc or {GNU_PE_LD} unavailable");
        return;
    }
    let plugin = mingw_gcc_lib().join("liblto_plugin.so");
    let wrapper = mingw_gcc_lib().join("lto-wrapper");
    if !plugin.exists() || !wrapper.exists() {
        eprintln!("skipping: MinGW LTO plugin unavailable");
        return;
    }
    let t = TestDir::new();
    let object = mingw_object(&t, "m", "int start(void) { return 0; }\n");
    let link = |linker: &Path, resolution: &str| {
        let pdb = t.path("out.pdb");
        let _ = std::fs::remove_file(&pdb);
        output_ok(
            Command::new(linker)
                .current_dir(t.dir.path())
                .arg("-plugin")
                .arg(&plugin)
                .arg(format!("-plugin-opt={}", wrapper.display()))
                .arg(format!("-plugin-opt=-fresolution={}", t.path(resolution).display()))
                .args(["-m", "i386pep", "-e", "start", "-o", "out.exe"])
                .arg(&object)
                .arg("--pdb=out.pdb")
                .env("BALD_CACHE", "0"),
            "PE link",
        );
        pdb_bytes(&pdb)
    };
    let reference = (link(&gnu_pe_ld(), "ccAAAAAA.res"), link(&gnu_pe_ld(), "ccBBBBBB.res"));
    assert!(reference.0 == reference.1, "GNU ld 2.44's PDB is no longer reproducible");
    let bald = (link(&bald_executable(), "ccAAAAAA.res"), link(&bald_executable(), "ccBBBBBB.res"));
    assert!(bald.0 == bald.1, "bald's PDB changes with gcc's temporary -fresolution file name");
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// With `--pdb=out.pdb` (a relative name, recorded as written in the
/// CodeView record) GNU ld 2.44's image does not depend on the directory it
/// links in: the GUID is a function of the link. Bald's is too, until the
/// command line carries a `--defsym` (or a `-u`, which i686 MinGW gcc
/// always passes as `-u ___register_frame_info -u
/// ___deregister_frame_info`): then the CodeView GUID, and so the image
/// and its checksum, change with the working directory, so the same build
/// in two checkouts or build trees gives different executables. Found by
/// the round-28 matrix: every i686 MinGW `-Wl,--pdb=` build differed across
/// working directories. Likely crates: bald-pe-write-plan /
/// bald-pe-image-metadata (GUID derivation when a synthetic `<command
/// line>`/`<defsym>` object leads the inputs).
#[test]
fn gnu_pe_pdb_guid_does_not_depend_on_the_working_directory_with_a_defsym() {
    if !have("x86_64-w64-mingw32-gcc") || !gnu_pe_ld().exists() {
        eprintln!("skipping: MinGW gcc or {GNU_PE_LD} unavailable");
        return;
    }
    let t = TestDir::new();
    let object = mingw_object(&t, "m", "int start(void) { return 0; }\n");
    let link = |linker: &Path, dir: &str| {
        let dir = t.path(dir);
        std::fs::create_dir_all(&dir).unwrap();
        output_ok(
            Command::new(linker)
                .current_dir(&dir)
                .args(["-m", "i386pep", "-e", "start", "--defsym=build_flag=1", "-o", "out.exe"])
                .arg(&object)
                .arg("--pdb=out.pdb")
                .env("BALD_CACHE", "0"),
            "PE link",
        );
        std::fs::read(dir.join("out.exe")).unwrap()
    };
    let reference = (link(&gnu_pe_ld(), "ref/one"), link(&gnu_pe_ld(), "ref/two/deeper"));
    assert!(reference.0 == reference.1, "GNU ld 2.44's image now depends on the working directory");
    let bald = (link(&bald_executable(), "bald/one"), link(&bald_executable(), "bald/two/deeper"));
    assert!(bald.0 == bald.1, "bald's image (CodeView GUID) changes with the working directory");
}
