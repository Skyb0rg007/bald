//! Helpers shared by this binary's modules.
// Most of this binary's modules run only on Linux; elsewhere their
// helpers here go unused.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use bald_test_support_lld::Flavor;
use bald_test_support_lld::reference_lld;
use bald_test_support_pe::pe::P;
use bald_test_support_pe::pe::bald_as_lld_link;
use bald_test_support_pe::pe::has;
use bald_test_support_pe::pe::pe_command;
use bald_test_support_pe::pe::read_u32;
use bald_test_support_pe::pe::readobj;
use bald_test_support_pe::pe::run;
use bald_test_support_pe::pe::tools;
use std::ffi::OsStr;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

/// GNU ld 2.44 for x86_64 MinGW, the GNU personality's reference.
pub(crate) const GNU_LD: &str = "/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld";

pub(crate) fn bald_as(t: &P, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    bald_test_support_base::bald_as(&dir, name)
}

pub(crate) fn bald_command(t: &P, name: &str) -> Command {
    let mut command = Command::new(bald_test_support_base::bald_as(t.dir.path(), name));
    command.env("BALD_CACHE", "0");
    command
}

pub(crate) fn assemble(t: &P, name: &str, source: &str) {
    std::fs::write(t.path(&format!("{name}.s")), source).unwrap();
    let output = Command::new("llvm-mc")
        .current_dir(t.dir.path())
        .args(["-filetype=obj", "-triple", "x86_64-pc-windows-msvc", &format!("{name}.s")])
        .args(["-o", &format!("{name}.obj")])
        .output()
        .unwrap();
    assert!(output.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&output.stderr));
}

/// Write `source` as `name` and compile it with clang for x86-64 MSVC.
pub(crate) fn cc(t: &P, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("obj");
    run(Command::new("clang")
        .args(["--target=x86_64-pc-windows-msvc", "-O1", "-c"])
        .args(flags)
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

/// Write `source` as `name` and compile it with clang for `target`.
pub(crate) fn cc_for(t: &P, target: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("obj");
    let driver = if name.ends_with(".cpp") { "clang++" } else { "clang" };
    run(Command::new(driver)
        .arg(format!("--target={target}"))
        .args(["-O1", "-c"])
        .args(flags)
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

pub(crate) fn clang_tools(extra: &[&str]) -> bool {
    for tool in ["clang", "llvm-readobj"].iter().chain(extra) {
        if !has(tool) {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

/// Whether `image`'s code contains `needle` (an `llvm-objdump -d` line part).
/// Read the actual `.CRT$XCU` pointer words; the map identifies their
/// functions and archive members without requiring a Windows runner.
pub(crate) fn constructor_order(image: &Path) -> String {
    constructor_order_by(image, |symbol, member| {
        let symbol = ["ctor", "ctor_ptr"].into_iter().find(|kind| *kind == symbol)?;
        Some((symbol, member.chars().next()?))
    })
}

/// [`constructor_order`] with `row` naming a map line's symbol (`ctor` or
/// `ctor_ptr`) and label from its symbol and member names.
pub(crate) fn constructor_order_by(image: &Path, row: impl Fn(&str, &str) -> Option<(&'static str, char)>) -> String {
    let bytes = std::fs::read(image).unwrap();
    let u16_at = |at| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
    let u32_at = |at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let u64_at = |at| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let coff = u32_at(0x3c) as usize + 4;
    let optional = coff + 20;
    assert_eq!(u16_at(optional), 0x20b, "the fixture is PE32+");
    let image_base = u64_at(optional + 24);
    let sections = optional + u16_at(coff + 16) as usize;
    let file_offset = |address: u64| {
        let rva = address.checked_sub(image_base).unwrap();
        for index in 0..u16_at(coff + 2) as usize {
            let section = sections + index * 40;
            let base = u32_at(section + 12) as u64;
            let length = u32_at(section + 16) as u64;
            if rva >= base && rva - base < length {
                return (u32_at(section + 20) as u64 + rva - base) as usize;
            }
        }
        panic!("constructor pointer address outside initialized PE sections");
    };
    let map = std::fs::read_to_string(image.with_extension("map")).unwrap();
    let rows: Vec<_> = map
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let address = u64::from_str_radix(fields.get(2)?, 16).ok()?;
            let (symbol, label) = row(fields.get(1)?, fields.get(3)?.rsplit([':', '/', '\\']).next()?)?;
            Some((symbol, address, label))
        })
        .collect();
    let mut slots: Vec<_> = rows.iter().filter(|row| row.0 == "ctor_ptr").map(|row| row.1).collect();
    slots.sort_unstable();
    slots
        .into_iter()
        .map(|slot| {
            let target = u64_at(file_offset(slot));
            rows.iter().find(|row| row.0 == "ctor" && row.1 == target).expect("pointer names a constructor").2
        })
        .collect()
}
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
    std::env::var_os("BALD_REFERENCE_MINGW_LD").map_or_else(|| PathBuf::from(GNU_LD), PathBuf::from)
}

pub(crate) fn gnu_link_both(t: &P, stem: &str, args: &[&OsStr]) -> [(PathBuf, Output); 2] {
    let link = bald_test_support_base::bald_as(t.dir.path(), "x86_64-w64-mingw32-ld");
    [(Command::new(gnu_ld()), "ref"), (Command::new(&link), "bald")].map(|(mut command, who)| {
        let out = t.path(&format!("{stem}.{who}.exe"));
        let output =
            command.env("BALD_CACHE", "0").current_dir(t.dir.path()).args(args).arg("-o").arg(&out).output().unwrap();
        (out, output)
    })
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

/// The GNU-personality tools (MinGW gcc/ar/dlltool, GNU ld 2.44), or a skip.
pub(crate) fn have_mingw() -> bool {
    have_mingw_tools(&["x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-ar", "x86_64-w64-mingw32-dlltool", "llvm-nm"])
}

pub(crate) fn have_mingw_tools(tools: &[&str]) -> bool {
    for tool in tools {
        if !has(tool) {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    if !gnu_ld().exists() {
        eprintln!("skipping: {} missing", gnu_ld().display());
        return false;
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

/// Link with `linker` (lld-link) as a console program entered at `mainCRTStartup`.
pub(crate) fn lld_link(linker: &Path, out: &Path, args: &[&str], inputs: &[&Path]) -> Output {
    Command::new(linker)
        .args(["/nologo", "/nodefaultlib", "/subsystem:console", "/entry:mainCRTStartup"])
        .arg(format!("/out:{}", out.display()))
        .args(args)
        .args(inputs)
        .env("BALD_CACHE", "0")
        .output()
        .unwrap()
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

pub(crate) fn mc_tools(extra: &[&str]) -> bool {
    for tool in ["llvm-mc", "llvm-readobj"].iter().chain(extra) {
        if !has(tool) {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

pub(crate) fn reference() -> Option<&'static Path> {
    let path = Path::new(GNU_LD);
    path.is_file().then_some(path)
}

pub(crate) fn text(output: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))
}

/// Assemble `source` for `x86_64-pc-windows-msvc` into `<name>.obj`.
pub(crate) fn x64(t: &P, name: &str, source: &str) -> PathBuf {
    t.assemble(name, "x86_64-pc-windows-msvc", source)
}

/// The section header names, in header order.
pub(crate) fn header_section_names(image: &Path) -> Vec<String> {
    let file = std::fs::read(image).unwrap();
    let coff = read_u32(&file, 0x3c) as usize + 4;
    let count = u16::from_le_bytes([file[coff + 2], file[coff + 3]]) as usize;
    let optional = u16::from_le_bytes([file[coff + 16], file[coff + 17]]) as usize;
    (0..count)
        .map(|index| {
            let header = coff + 20 + optional + 40 * index;
            let raw = &file[header..header + 8];
            String::from_utf8(raw[..raw.iter().position(|&byte| byte == 0).unwrap_or(8)].to_vec()).unwrap()
        })
        .collect()
}

/// The image's section names in header order.
pub(crate) fn section_names(image: &Path) -> Vec<String> {
    readobj(&["--sections"], image)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Name: "))
        .map(|name| name.split(' ').next().unwrap().to_string())
        .collect()
}

/// A kernel32 import library with `ExitProcess` at `lib`, from `dlltool`
/// (the program and its leading arguments).
pub(crate) fn kernel32_import(t: &P, dlltool: &[&str], lib: &Path) {
    std::fs::write(t.path("k32.def"), "LIBRARY kernel32.dll\nEXPORTS\nExitProcess\n").unwrap();
    run(Command::new(dlltool[0]).args(&dlltool[1..]).arg("-d").arg(t.path("k32.def")).arg("-l").arg(lib));
}

/// Run bald as `lld-link` in the test directory with `args`; it must
/// succeed. Returns its stderr.
pub(crate) fn bald_lld_link_ok(t: &P, args: &[&str]) -> String {
    let output =
        bald_as_lld_link(t.dir.path()).env("BALD_CACHE", "0").current_dir(t.dir.path()).args(args).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "bald lld-link failed: {stderr}");
    stderr
}

pub(crate) fn lto_link_both(t: &P, tag: &str, inputs: &[&Path]) -> [(std::process::Output, PathBuf); 2] {
    let mut bald = bald_as_lld_link(t.dir.path());
    bald.env("BALD_CACHE", "0");
    [(reference_lld(Flavor::LldLink), "ref"), (bald, "bald")].map(|(mut command, who)| {
        let image = t.path(&format!("{tag}.{who}.exe"));
        let output = command
            .current_dir(t.dir.path())
            .args(["/entry:mainCRTStartup", "/subsystem:console", "/nodefaultlib"])
            .arg(format!("/out:{}", image.display()))
            .args(inputs)
            .output()
            .unwrap();
        (output, image)
    })
}
