//! Helpers shared by this binary's modules.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::Flavor;
use bald_test_support_lld::reference_lld;
use bald_test_support_pe::pe::P;
use bald_test_support_pe::pe::bald_as_lld_link;
use bald_test_support_pe::pe::has;
use bald_test_support_pe::pe::pe_command;
use bald_test_support_pe::pe::readobj;
use bald_test_support_pe::pe::run;
use bald_test_support_pe::pe::tools;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

/// GNU ld 2.44 for x86_64 MinGW, the GNU personality's reference.
pub(crate) const GNU_LD: &str = "/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld";

pub(crate) fn bald_as(t: &P, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    if !link.exists() {
        #[cfg(unix)]
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
        // Windows symlinks need a privilege: a hard link names the same file.
        #[cfg(not(unix))]
        std::fs::hard_link(bald_executable(), &link).unwrap();
    }
    link
}

/// Whether `image`'s code contains `needle` (an `llvm-objdump -d` line part).
pub(crate) fn disassembly_has(image: &Path, needle: &str) -> bool {
    run(Command::new("llvm-objdump").arg("-d").arg(image)).contains(needle)
}

/// Exit status of `image` under Wine (or natively), if a runner exists.
pub(crate) fn exit_code(image: &Path) -> Option<i32> {
    pe_command(image).map(|mut command| command.output().unwrap().status.code().unwrap_or(-1))
}

/// The names in a DLL's export table, sorted.
pub(crate) fn exports(dll: &Path) -> Vec<String> {
    let text = run(Command::new("llvm-readobj").arg("--coff-exports").arg(dll));
    let mut names: Vec<String> =
        text.lines().filter_map(|line| line.trim().strip_prefix("Name: ")).map(str::to_owned).collect();
    names.sort();
    names
}

pub(crate) fn gcc(t: &P, name: &str, source: &str) {
    std::fs::write(t.path(&format!("{name}.c")), source).unwrap();
    run(Command::new("x86_64-w64-mingw32-gcc").current_dir(t.path("")).args(["-O1", "-c", &format!("{name}.c")]));
}

pub(crate) fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_PE_LD").map_or_else(
        || PathBuf::from("/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld"),
        PathBuf::from,
    )
}

pub(crate) fn have(extra: &[&str]) -> bool {
    if !tools() {
        eprintln!("skipping: clang or llvm-readobj missing");
        return false;
    }
    for tool in extra {
        if !has(tool) {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

/// The `Symbol:` names of each import descriptor, as (DLL, name) pairs.
pub(crate) fn imported(image: &Path) -> Vec<(String, String)> {
    let text = run(Command::new("llvm-readobj").arg("--coff-imports").arg(image));
    let mut out = Vec::new();
    let mut dll = String::new();
    for line in text.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("Name: ") {
            dll = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("Symbol: ") {
            out.push((dll.clone(), rest.split(' ').next().unwrap_or("").to_owned()));
        }
    }
    out
}

/// DLL names of an image's import descriptors, in directory order.
pub(crate) fn imported_dlls(image: &Path) -> Vec<String> {
    readobj(&["--coff-imports"], image)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Name: "))
        .map(str::to_string)
        .collect()
}

pub(crate) fn link(t: &P, linker: &Path, args: &[&str]) {
    run(Command::new(linker).current_dir(t.path("")).args(args).env("BALD_CACHE", "0"));
}

pub(crate) fn link_both(t: &P, stem: &str, ext: &str, args: &[&Path]) -> [(PathBuf, Output); 2] {
    let mut bald = bald_as_lld_link(t.dir.path());
    bald.env("BALD_CACHE", "0");
    [(reference_lld(Flavor::LldLink), "ref"), (bald, "bald")].map(|(mut command, who)| {
        let out = t.path(&format!("{stem}.{who}.{ext}"));
        let output = command.current_dir(t.dir.path()).arg(format!("/out:{}", out.display())).args(args).output();
        (out, output.unwrap())
    })
}

/// Compile MinGW C `source` as `name` into `name.o`.
pub(crate) fn mingw_cc(t: &P, name: &str, source: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    run(Command::new("x86_64-w64-mingw32-gcc").args(["-O1", "-c"]).arg(&path).arg("-o").arg(&object));
    object
}

/// Assemble `source` for `x86_64-pc-windows-msvc` into `<name>.obj`.
pub(crate) fn x64(t: &P, name: &str, source: &str) -> PathBuf {
    t.assemble(name, "x86_64-pc-windows-msvc", source)
}
