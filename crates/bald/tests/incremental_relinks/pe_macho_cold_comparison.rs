//! Round-8 audit: PE and Mach-O incremental relinks against cold links.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::macho::{Sdk, have_arm64_clang};
use bald_test_support_pe::pe::{P, has, readobj, run};
use std::path::Path;
use std::process::Command;

fn coff_tools() -> bool {
    let available = ["llvm-mc", "llvm-readobj", "llvm-dlltool"].into_iter().all(has);
    if !available {
        eprintln!("skipping: LLVM COFF tools unavailable");
    }
    available
}

fn import_dlls(image: &Path) -> Vec<String> {
    readobj(&["--coff-imports"], image)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Name: ").map(str::to_owned))
        .collect()
}

/// GNU personality (`ld` symlink) MinGW link of `inputs` into `image`.
fn gnu_link(t: &P, image: &Path, cache: &str, inputs: &[&Path]) -> String {
    let ld = t.path("ld");
    if !ld.exists() {
        std::os::unix::fs::symlink(bald_executable(), &ld).unwrap();
    }
    let output = Command::new(ld)
        .env("BALD_CACHE", cache)
        .args(["--no-fork", "--stats", "-m", "i386pep", "-e", "start", "--no-insert-timestamp", "--incremental", "-o"])
        .arg(image)
        .args(inputs)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Severity: runtime. Input: compiler-generated.
///
/// GNU ld orders import descriptors as it extracts the import members, so
/// when `helper.o` starts calling `alpha_fn` and `alpha.lib` precedes
/// `zeta.lib` on the command line, a fresh link (GNU ld 2.44 and bald with
/// `BALD_CACHE=0` alike) lists `alpha.dll` before `zeta.dll`. Bald's GNU
/// re-placing patch instead appends the new DLL's descriptor after the
/// existing ones (`append_import_dlls`, kept for GNU when round 7 made LLD
/// personalities refuse it). The Windows loader loads and initialises DLLs
/// in descriptor order, so after the incremental relink `zeta.dll`'s
/// `DllMain` runs before `alpha.dll`'s, unlike the cold link (observed under
/// Wine with printing DllMains and short import libraries from llvm-dlltool,
/// as llvm-mingw and Rust raw-dylib produce).
#[test]
fn gnu_patch_places_a_new_dll_where_a_fresh_link_discovers_it() {
    if !coff_tools() {
        return;
    }
    let t = P::new();
    let alpha = t.import_lib("alpha", &["alpha_fn"]).unwrap();
    let zeta = t.import_lib("zeta", &["zeta_fn"]).unwrap();
    let main =
        t.assemble("main", "x86_64-w64-mingw32", ".text\n.globl start\nstart:\ncallq zeta_fn\ncallq helper\nretq\n");
    let helper = t.path("helper.obj");
    let first = t.assemble("h1", "x86_64-w64-mingw32", ".text\n.globl helper\nhelper:\nretq\n");
    std::fs::copy(first, &helper).unwrap();
    let image = t.path("cached.exe");
    let cache = t.path("cache");
    let cache = cache.to_str().unwrap();
    gnu_link(&t, &image, cache, &[&main, &helper, &alpha, &zeta]);
    assert_eq!(import_dlls(&image), ["zeta.dll"]);
    let old_imports = readobj(&["--coff-imports"], &image);
    let zeta_iat = old_imports.lines().find(|line| line.contains("ImportAddressTableRVA:")).unwrap().trim().to_owned();

    let second = t.assemble("h2", "x86_64-w64-mingw32", ".text\n.globl helper\nhelper:\ncallq alpha_fn\nretq\n");
    std::fs::copy(second, &helper).unwrap();
    let stats = gnu_link(&t, &image, cache, &[&main, &helper, &alpha, &zeta]);
    assert!(stats.contains("pe-replace-emit"), "DLL insertion must retain the incremental path: {stats}");
    let imports = readobj(&["--coff-imports"], &image);
    assert!(
        imports.split("Name: zeta.dll").nth(1).unwrap().contains(&zeta_iat),
        "the existing DLL's IAT must stay fixed: {imports}"
    );

    let cold = t.path("cold.exe");
    gnu_link(&t, &cold, "0", &[&main, &helper, &alpha, &zeta]);
    assert_eq!(import_dlls(&cold), ["alpha.dll", "zeta.dll"], "fresh link discovery order");
    assert_eq!(import_dlls(&image), import_dlls(&cold), "incremental relink must keep the fresh link's DLL order");
}

fn macho_flags(image: &Path) -> u32 {
    let bytes = std::fs::read(image).unwrap();
    u32::from_le_bytes(bytes[24..28].try_into().unwrap())
}

fn clang_arm64(t: &P, name: &str, source: &str) -> std::path::PathBuf {
    let path = t.path(&format!("{name}.c"));
    std::fs::write(&path, source).unwrap();
    let object = t.path(&format!("{name}.o"));
    run(Command::new("clang").args(["-target", "arm64-apple-macos13", "-O1", "-c"]).arg(&path).arg("-o").arg(&object));
    object
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// ld64.lld sets MH_WEAK_DEFINES and MH_BINDS_TO_WEAK on a dylib because it
/// exports a weak definition, and sets neither once no weak export remains
/// (LLD 23 and bald's cold link agree). When the only weak definition
/// (`__attribute__((weak)) int lib_w`, which nothing in the dylib calls)
/// becomes a strong one, bald's Mach-O incremental patch clears
/// MH_WEAK_DEFINES but keeps MH_BINDS_TO_WEAK: `bald-macho-incr/src/patch.rs`
/// recomputes 0x8000 from the new exports, then only ever ORs 0x10000 in.
/// The patched dylib's header (`otool -hv`, dyld's `usesWeakDefs`) still
/// claims weak binding a fresh link no longer has.
#[test]
fn macho_patch_clears_binds_to_weak_with_the_last_weak_export() {
    if !have_arm64_clang() || !has("llvm-objdump") {
        eprintln!("skipping: needs clang for arm64 Mach-O");
        return;
    }
    let t = P::new();
    let sdk = Sdk::stand_in();
    let ld = t.path("ld64.lld");
    std::os::unix::fs::symlink(bald_executable(), &ld).unwrap();
    let user = clang_arm64(&t, "user", "int lib_a(int x) { return x + 1; }\n");
    let weak = clang_arm64(
        &t,
        "weak",
        "__attribute__((weak)) int lib_w(int x) { return x; }\nint lib_d(int x) { return x - 1; }\n",
    );
    let object = t.path("lib.o");
    std::fs::copy(&weak, &object).unwrap();
    let link = |program: &Path, image: &Path, cache: &str| {
        let mut command = Command::new(program);
        command
            .env("BALD_CACHE", cache)
            .args(["-arch", "arm64", "-platform_version", "macos", "13.0", "13.0", "-syslibroot", &sdk.path])
            .args(["-lSystem", "-dylib", "-install_name", "@rpath/libx.dylib", "-o"])
            .arg(image)
            .arg(&user)
            .arg(&object);
        if program == ld.as_path() {
            command.args(["--no-fork", "--incremental"]);
        }
        run(&mut command);
    };
    let image = t.path("libx.dylib");
    let cache = t.path("cache");
    let cache = cache.to_str().unwrap();
    link(&ld, &image, cache);
    assert_eq!(macho_flags(&image) & 0x1_8000, 0x1_8000, "a weak export sets both flags");

    let strong = clang_arm64(&t, "strong", "int lib_w(int x) { return x + 5; }\nint lib_d(int x) { return x - 1; }\n");
    std::fs::copy(&strong, &object).unwrap();
    link(&ld, &image, cache);

    let reference = t.path("reference.dylib");
    link(&reference_lld_path(Flavor::Ld64Lld), &reference, "0");
    let cold = t.path("cold.dylib");
    link(&ld, &cold, "0");
    assert_eq!(macho_flags(&reference) & 0x1_8000, 0, "ld64.lld drops both flags");
    assert_eq!(macho_flags(&cold) & 0x1_8000, 0, "bald's cold link drops both flags");
    assert_eq!(
        macho_flags(&image) & 0x1_8000,
        0,
        "the incremental relink must drop MH_BINDS_TO_WEAK with the last weak export: {:#x}",
        macho_flags(&image)
    );
}

/// The dylib column `llvm-objdump --dyld-info` prints for `symbol`'s bind.
fn bind_dylib(image: &Path, symbol: &str) -> Option<String> {
    let text = run(Command::new("llvm-objdump").args(["--macho", "--dyld-info"]).arg(image));
    text.lines().find(|line| line.split_whitespace().last() == Some(symbol)).map(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        fields[fields.len() - 2].to_owned()
    })
}

/// Severity: runtime. Input: compiler-generated.
///
/// A reference to a name a dylib defines weakly is bound by weak lookup
/// (`BIND_SPECIAL_DYLIB_WEAK_LOOKUP`, ordinal -3 in the chained-fixup
/// imports): dyld coalesces it with the first weak or strong definition
/// among the loaded images, which is how C++ inline/template definitions
/// keep one identity. LLD 23 and bald's cold link bind `_wfn` that way.
/// When an edit makes `g.o` start calling `wfn`, bald's Mach-O incremental
/// patch adds the import with `libw.dylib`'s two-level ordinal instead, so
/// the patched program binds straight to libw's copy and skips coalescing
/// with any other image's definition.
#[test]
fn macho_patch_binds_a_new_weak_import_through_weak_lookup() {
    if !have_arm64_clang() || !has("llvm-objdump") {
        eprintln!("skipping: needs clang for arm64 Mach-O");
        return;
    }
    let t = P::new();
    let sdk = Sdk::stand_in();
    let ld = t.path("ld64.lld");
    std::os::unix::fs::symlink(bald_executable(), &ld).unwrap();
    let command = |program: &Path, cache: &str| {
        let mut command = Command::new(program);
        command
            .env("BALD_CACHE", cache)
            .args(["-arch", "arm64", "-platform_version", "macos", "13.0", "13.0", "-syslibroot", &sdk.path])
            .arg("-lSystem");
        command
    };
    let weak =
        clang_arm64(&t, "lw", "__attribute__((weak)) int wfn(void) { return 7; }\nint sfn(void) { return 1; }\n");
    let dylib = t.path("libw.dylib");
    run(command(&ld, "0").args(["-dylib", "-install_name", "@rpath/libw.dylib", "-o"]).arg(&dylib).arg(&weak));
    let main = clang_arm64(&t, "em", "int sfn(void); int g(void); int main(void) { return sfn() + g(); }\n");
    let g = t.path("g.o");
    std::fs::copy(clang_arm64(&t, "g1", "int g(void) { return 2; }\n"), &g).unwrap();
    let image = t.path("prog");
    let cache = t.path("cache");
    let cache = cache.to_str().unwrap();
    let link = |program: &Path, image: &Path, cache: &str| {
        let mut command = command(program, cache);
        if program == ld.as_path() {
            command.args(["--no-fork", "--incremental"]);
        }
        run(command.arg("-o").arg(image).arg(&main).arg(&g).arg(&dylib));
    };
    link(&ld, &image, cache);
    std::fs::copy(clang_arm64(&t, "g2", "int wfn(void);\nint g(void) { return wfn(); }\n"), &g).unwrap();
    link(&ld, &image, cache);

    let reference = t.path("reference");
    link(&reference_lld_path(Flavor::Ld64Lld), &reference, "0");
    let cold = t.path("cold");
    link(&ld, &cold, "0");
    assert_eq!(bind_dylib(&reference, "_wfn").as_deref(), Some("weak"), "ld64.lld binds by weak lookup");
    assert_eq!(bind_dylib(&cold, "_wfn").as_deref(), Some("weak"), "bald's cold link binds by weak lookup");
    assert_eq!(
        bind_dylib(&image, "_wfn").as_deref(),
        Some("weak"),
        "the incremental relink must bind by weak lookup too"
    );
    // The patched state must retain the weak ordinal for the next edit too.
    std::fs::copy(clang_arm64(&t, "g3", "int wfn(void);\nint g(void) { return wfn() + 1; }\n"), &g).unwrap();
    link(&ld, &image, cache);
    assert_eq!(bind_dylib(&image, "_wfn").as_deref(), Some("weak"));
    assert_ne!(macho_flags(&image) & 0x10000, 0);
}
