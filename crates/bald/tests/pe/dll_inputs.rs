//! GNU ld's direct linking to a DLL: a MinGW link names `foo.dll`, or finds
//! it with `-lfoo`, where it would use an import library. Each test links the
//! same command with GNU ld and bald and compares the import tables.

use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{P, has, pe_command, pe_section, read_u32, run, run_err, stderr};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BALD: &str = env!("CARGO_BIN_EXE_bald");

/// A MinGW toolchain for `triple`: gcc, GNU ld and objdump.
struct Mingw {
    triple: &'static str,
}

impl Mingw {
    fn find(triple: &'static str) -> Option<Self> {
        ["gcc", "ld", "objdump"]
            .iter()
            .all(|tool| has(&format!("{triple}-{tool}")))
            .then_some(Mingw { triple })
    }

    fn tool(&self, tool: &str) -> Command {
        Command::new(format!("{}-{tool}", self.triple))
    }

    fn file(&self, name: &str) -> PathBuf {
        let out = run(self.tool("gcc").arg(format!("-print-file-name={name}")));
        PathBuf::from(out.trim())
    }

    /// Compile `src` to `<name>.o`.
    fn cc(&self, t: &P, name: &str, src: &str) -> PathBuf {
        let source = t.path(&format!("{name}.c"));
        std::fs::write(&source, src).unwrap();
        let object = t.path(&format!("{name}.o"));
        run(self
            .tool("gcc")
            .args(["-O1", "-c"])
            .arg(&source)
            .arg("-o")
            .arg(&object));
        object
    }

    /// Build `<name>.dll` from `src`, with `extra` gcc arguments.
    fn dll(&self, t: &P, name: &str, src: &str, extra: &[&str]) -> PathBuf {
        let source = t.path(&format!("{name}.c"));
        std::fs::write(&source, src).unwrap();
        let dll = t.path(&format!("{name}.dll"));
        run(self
            .tool("gcc")
            .arg("-shared")
            .arg(&source)
            .args(extra)
            .arg("-o")
            .arg(&dll));
        dll
    }

    /// The command gcc's driver runs to link a console program, for GNU ld
    /// or bald (`linker`), with `args` in place of the user's inputs.
    fn link(&self, linker: &str, out: &Path, args: &[&std::ffi::OsStr]) -> Command {
        let crt2 = self.file("crt2.o");
        let crtbegin = self.file("crtbegin.o");
        let mut command = Command::new(linker);
        if linker == BALD {
            command.arg("--no-fork").env_remove("BALD_CACHE");
        }
        let emulation = if self.triple.starts_with("i686") {
            "i386pe"
        } else {
            "i386pep"
        };
        command
            .args(["-m", emulation, "-Bdynamic", "-o"])
            .arg(out)
            .arg(&crt2)
            .arg(&crtbegin)
            .arg(format!("-L{}", crtbegin.parent().unwrap().display()))
            .arg(format!("-L{}", crt2.parent().unwrap().display()))
            .args(args);
        for _ in 0..2 {
            command.args([
                "-lmingw32",
                "-lgcc",
                "-lgcc_eh",
                "-lmoldname",
                "-lmingwex",
                "-lmsvcrt",
                "-lkernel32",
            ]);
        }
        command.arg(self.file("crtend.o"));
        command
    }

    /// Link with GNU ld (`ld.exe`) and bald (`bald.exe`), which must both
    /// succeed importing the same entries; returns bald's image and both
    /// linkers' stderr.
    fn link_both(&self, t: &P, args: &[&std::ffi::OsStr]) -> (PathBuf, String, String) {
        let reference = t.path("ld.exe");
        let gnu = output(&mut self.link(&format!("{}-ld", self.triple), &reference, args));
        let image = t.path("bald.exe");
        let bald = output(&mut self.link(BALD, &image, args));
        // DLL order follows ld's sort of archive paths, which bald does not
        // mimic for import libraries.
        let sorted = |image: &Path| {
            let mut tables = self.imports(image);
            tables.sort();
            tables
        };
        assert_eq!(sorted(&image), sorted(&reference));
        (image, gnu, bald)
    }

    /// Each imported DLL in table order, with its (hint, name) entries.
    fn imports(&self, image: &Path) -> Vec<(String, Vec<(u32, String)>)> {
        let dump = run(self.tool("objdump").arg("-p").arg(image));
        let mut tables: Vec<(String, Vec<(u32, String)>)> = Vec::new();
        let mut inside = false;
        for line in dump.lines() {
            if line.starts_with("The Import Tables") {
                inside = true;
            } else if inside && line.starts_with("The ") {
                break;
            } else if let Some(dll) = line.trim().strip_prefix("DLL Name: ").filter(|_| inside) {
                tables.push((dll.to_owned(), Vec::new()));
            } else if inside
                && line.starts_with('\t')
                && let Some((_, entry)) = line[1..].split_once('\t')
                && let Some((hint, name)) = entry.trim().split_once(char::is_whitespace)
                && let Ok(hint) = hint.parse()
            {
                tables
                    .last_mut()
                    .unwrap()
                    .1
                    .push((hint, name.trim().to_owned()));
            }
        }
        // Lookup-table order within a DLL is the linker's own.
        for (_, entries) in &mut tables {
            entries.sort();
        }
        tables
    }
}

fn output(command: &mut Command) -> String {
    let out: Output = command.output().unwrap();
    assert!(out.status.success(), "{command:?}: {}", stderr(&out));
    stderr(&out)
}

fn os<'a>(args: &'a [&'a str]) -> Vec<&'a std::ffi::OsStr> {
    args.iter().map(std::ffi::OsStr::new).collect()
}

/// Run `image` (beside its DLLs) and check its exit code.
fn assert_exit(image: &Path, expected: i32) {
    let Some(mut command) = pe_command(image) else {
        return;
    };
    let output = command.output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(expected),
        "{}: {}",
        image.display(),
        stderr(&output)
    );
}

/// Name order need not equal ordinal order, export directories can occupy
/// .rdata, and data sections need not use conventional names. Each DLL-input
/// image must execute just like the provider's explicit import library.
#[test]
fn dll_inputs_classify_reordered_forwarded_and_custom_exports() {
    if !has("clang") {
        return;
    }
    for triple in ["x86_64-w64-mingw32", "i686-w64-mingw32"] {
        let Some(mingw) = Mingw::find(triple) else {
            continue;
        };
        let t = P::new();
        let definition = t.path("provider.def");
        std::fs::write(&definition, "EXPORTS\na_func @9\nz_value @1 DATA\n").unwrap();
        let implib = t.path("provider.lib");
        let library_flag = format!("-Wl,--out-implib,{}", implib.display());
        let provider = mingw.dll(
            &t,
            "provider",
            "int a_func(void) { return 35; } int z_value = 7;",
            &[definition.to_str().unwrap(), &library_flag],
        );
        let root = mingw.cc(&t, "reordered", "int a_func(void); __declspec(dllimport) extern int z_value; int main(void) { return a_func() + z_value; }");
        for input in [&provider, &implib] {
            let image = t.path("reordered.exe");
            output(&mut mingw.link(BALD, &image, &[root.as_os_str(), input.as_os_str()]));
            assert_exit(&image, 42);
        }

        let target = if triple.starts_with("i686") {
            "i686-pc-windows-msvc"
        } else {
            "x86_64-pc-windows-msvc"
        };
        let dummy = t.cc_flags(target, "dummy.c", "int unused(void) { return 0; }", &[]);
        let forward = t.path("forward.dll");
        let forward_lib = t.path("forward.lib");
        run(reference_lld(Flavor::LldLink)
            // LLVM 18's i386 DEF parser prefixes the forwarder's DLL name
            // with '_'; the command-line export preserves the requested name.
            .args([
                "/dll",
                "/noentry",
                "/nodefaultlib",
                "/safeseh:no",
                "/export:forwarded=provider.a_func",
            ])
            .arg(format!("/out:{}", forward.display()))
            .arg(format!("/implib:{}", forward_lib.display()))
            .arg(dummy));
        let (rva, data) = pe_section(&forward, b".rdata");
        assert!(rva != 0 && data.windows(16).any(|s| s == b"provider.a_func\0"));
        let root = mingw.cc(
            &t,
            "forwarded",
            "int forwarded(void); int main(void) { return forwarded() + 7; }",
        );
        for input in [&forward, &forward_lib] {
            let image = t.path("forwarded.exe");
            output(&mut mingw.link(BALD, &image, &[root.as_os_str(), input.as_os_str()]));
            assert_exit(&image, 42);
        }

        let implib = t.path("custom.lib");
        let library_flag = format!("-Wl,--out-implib,{}", implib.display());
        let custom = mingw.dll(
            &t,
            "custom",
            "__declspec(dllexport) int custom_value __attribute__((section(\".custom\"))) = 42;",
            &[&library_flag],
        );
        let (_, data) = pe_section(&custom, b".custom");
        assert_eq!(&data[..4], &42u32.to_le_bytes());
        let root = mingw.cc(
            &t,
            "custom",
            "extern int custom_value; int main(void) { return custom_value; }",
        );
        for input in [&custom, &implib] {
            let image = t.path("custom.exe");
            output(&mut mingw.link(BALD, &image, &[root.as_os_str(), input.as_os_str()]));
            assert_exit(&image, 42);
        }
    }
}

#[test]
fn dll_input_metadata_uses_image_rvas_and_raw_section_extents() {
    for triple in ["x86_64-w64-mingw32", "i686-w64-mingw32"] {
        let Some(mingw) = Mingw::find(triple) else {
            continue;
        };
        let t = P::new();
        let provider = mingw.dll(&t, "provider", "__declspec(dllexport) int a_func(void) { return 35; } __declspec(dllexport) int z_value = 7;", &[]);
        let root = mingw.cc(&t, "root", "int a_func(void); __declspec(dllimport) extern int z_value; int main(void) { return a_func() + z_value; }");
        let original = std::fs::read(&provider).unwrap();
        let pe = read_u32(&original, 0x3c) as usize;
        let optional = pe + 24;
        let count = u16::from_le_bytes(original[pe + 6..pe + 8].try_into().unwrap()) as usize;
        let sections =
            optional + u16::from_le_bytes(original[pe + 20..pe + 22].try_into().unwrap()) as usize;
        let directories = optional + if triple.starts_with("i686") { 96 } else { 112 };
        let export_rva = read_u32(&original, directories);
        let file_offset = |rva: u32| {
            (0..count)
                .find_map(|index| {
                    let section = sections + index * 40;
                    let address = read_u32(&original, section + 12);
                    let size = read_u32(&original, section + 16);
                    (address <= rva && rva - address < size).then(|| {
                        read_u32(&original, section + 20) as usize + (rva - address) as usize
                    })
                })
                .unwrap()
        };
        let export = file_offset(export_rva);
        let spare_header = (sections + count * 40).next_multiple_of(16);
        assert!(spare_header + 40 <= read_u32(&original, optional + 60) as usize);
        for variant in [
            "short-directory",
            "header-directory",
            "header-name",
            "zero-virtual-size",
        ] {
            let mut image = original.clone();
            match variant {
                "short-directory" => {
                    image[directories + 4..directories + 8].copy_from_slice(&40u32.to_le_bytes())
                }
                "header-directory" => {
                    image.copy_within(export..export + 40, spare_header);
                    image[directories..directories + 4]
                        .copy_from_slice(&(spare_header as u32).to_le_bytes());
                    image[directories + 4..directories + 8].copy_from_slice(&40u32.to_le_bytes());
                }
                "header-name" => {
                    let names = file_offset(read_u32(&original, export + 32));
                    let name = file_offset(read_u32(&original, names));
                    assert_eq!(&original[name..name + 7], b"a_func\0");
                    image.copy_within(name..name + 7, spare_header);
                    image[names..names + 4].copy_from_slice(&(spare_header as u32).to_le_bytes());
                }
                _ => {
                    for index in 0..count {
                        let at = sections + index * 40 + 8;
                        image[at..at + 4].fill(0);
                    }
                }
            }
            // Mutated fixture metadata invalidates GNU ld's optional checksum.
            image[optional + 64..optional + 68].fill(0);
            std::fs::write(&provider, image).unwrap();
            let output_image = t.path(&format!("{variant}.exe"));
            output(&mut mingw.link(
                BALD,
                &output_image,
                &[
                    root.as_os_str(),
                    provider.as_os_str(),
                    "--disable-auto-import".as_ref(),
                ],
            ));
            assert_exit(&output_image, 42);
        }
    }
}

const LIBRARY: &str = r"
__declspec(dllexport) int value = 40;
__declspec(dllexport) const int constant = 1;
__declspec(dllexport) int add(int a, int b) { return a + b; }
__declspec(dllexport) int __stdcall mul(int a, int b) { return a * b; }
__declspec(dllexport) int __fastcall difference(int a, int b) { return a - b; }
int by_ordinal(void) { return 2; }
";

const DEFINITION: &str = "EXPORTS
value DATA
constant DATA
add
mul
difference
by_ordinal @9 NONAME
";

/// `value` and `constant` are DATA (in .data and .rdata), reached by
/// auto-import; the result is 42.
const PROGRAM: &str = r"
extern int value;
extern const int constant;
int add(int, int);
int __stdcall mul(int, int);
int __fastcall difference(int, int);
int main(void) { return add(value, constant) + mul(1, 1) + difference(1, 1) - 0; }
";

#[test]
fn dll_inputs_import_like_gnu_ld() {
    let Some(mingw) = Mingw::find("x86_64-w64-mingw32") else {
        eprintln!("skipping: x86_64 MinGW gcc/binutils not installed");
        return;
    };
    let t = P::new();
    let definition = t.path("lib.def");
    std::fs::write(&definition, DEFINITION).unwrap();
    let dll = mingw.dll(&t, "provider", LIBRARY, &[definition.to_str().unwrap()]);
    let main = mingw.cc(&t, "main", PROGRAM);
    let args = [main.as_os_str(), dll.as_os_str()];
    let (image, ..) = mingw.link_both(&t, &args);
    let imports = mingw.imports(&image);
    // After every import library's DLL, as ld imports from a DLL once all
    // other inputs are loaded.
    assert_eq!(imports, mingw.imports(&t.path("ld.exe")));
    let (name, entries) = imports.last().unwrap();
    assert_eq!(name, "provider.dll");
    // Hints index the name table.
    let names = ["add", "constant", "difference", "mul", "value"];
    assert_eq!(
        *entries,
        names
            .iter()
            .enumerate()
            .map(|(hint, name)| (hint as u32, (*name).to_owned()))
            .collect::<Vec<_>>()
    );
    assert_exit(&image, 42);

    // ld imports only named exports: one only an ordinal names is undefined.
    let ordinal = mingw.cc(
        &t,
        "ordinal",
        "int by_ordinal(void); int main(void) { return by_ordinal(); }",
    );
    let args = [ordinal.as_os_str(), dll.as_os_str()];
    let error = run_err(&mut mingw.link(BALD, &t.path("ordinal.exe"), &args));
    assert!(error.contains("undefined symbol `by_ordinal`"), "{error}");
    run_err(&mut mingw.link(
        &format!("{}-ld", mingw.triple),
        &t.path("ordinal-ld.exe"),
        &args,
    ));

    // lld-link links import libraries only, as link.exe does.
    let error = run_err(
        Command::new(BALD)
            .args(["--no-fork", "/machine:x64", "/entry:main", "/nodefaultlib"])
            .arg(format!("/out:{}", t.path("lld.exe").display()))
            .arg(&main)
            .arg(&dll),
    );
    assert!(error.contains("neither a supported COFF object nor an archive"));
}

#[test]
fn library_search_prefers_import_libraries_then_dlls() {
    let Some(mingw) = Mingw::find("x86_64-w64-mingw32") else {
        eprintln!("skipping: x86_64 MinGW gcc/binutils not installed");
        return;
    };
    let t = P::new();
    let main = mingw.cc(
        &t,
        "main",
        "int add(int, int); int main(void) { return add(40, 2); }",
    );
    let source = "__declspec(dllexport) int add(int a, int b) { return a + b; }";
    // Each DLL's export directory names it, so the import table tells
    // which file the search took.
    let place = |dir: &str, name: &str, extra: &[&str]| {
        let dir = t.path(dir);
        std::fs::create_dir_all(&dir).unwrap();
        let built = mingw.dll(&t, name, source, extra);
        std::fs::rename(built, dir.join(format!("{name}.dll"))).unwrap();
    };
    // The import library is real.dll's.
    let implib = format!(
        "-Wl,--out-implib,{}",
        t.path("implib/libfoo.dll.a").display()
    );
    place("implib", "real", &[&implib]);
    place("implib", "foo", &[]);
    place("lib", "foo", &[]);
    place("lib", "libfoo", &[]);
    place("prefix", "libfoo", &[]);
    place("prefix", "cygfoo", &[]);
    place("plain", "foo", &[]);
    let cases: [(&str, &[&str], &str); 5] = [
        ("implib", &[], "real.dll"),
        ("lib", &[], "libfoo.dll"),
        ("prefix", &[], "libfoo.dll"),
        ("prefix", &["--dll-search-prefix=cyg"], "cygfoo.dll"),
        ("plain", &[], "foo.dll"),
    ];
    for (dir, extra, expected) in cases {
        let search = format!("-L{}", t.path(dir).display());
        let mut args = vec![main.as_os_str(), std::ffi::OsStr::new(&search)];
        args.extend(os(extra));
        args.push("-lfoo".as_ref());
        let (image, ..) = mingw.link_both(&t, &args);
        assert_eq!(
            mingw.imports(&image).last().unwrap().0,
            expected,
            "{dir} {extra:?}"
        );
    }
    // -Bstatic searches libfoo.a only.
    let search = format!("-L{}", t.path("plain").display());
    let static_args = ["-Bstatic", &search, "-lfoo"];
    let args = os(&static_args);
    let error = run_err(&mut mingw.link(BALD, &t.path("static.exe"), &args));
    assert!(error.contains("cannot find -lfoo"), "{error}");

    // A DLL for another machine is skipped, as an archive would be.
    if let Some(i686) = Mingw::find("i686-w64-mingw32") {
        let dir = t.path("mixed");
        std::fs::create_dir_all(&dir).unwrap();
        let wrong = i686.dll(&t, "wrong", source, &[]);
        std::fs::rename(wrong, dir.join("libfoo.dll")).unwrap();
        std::fs::copy(t.path("plain/foo.dll"), dir.join("foo.dll")).unwrap();
        let search = format!("-L{}", dir.display());
        let args = [main.as_os_str(), search.as_ref(), "-lfoo".as_ref()];
        let (image, gnu, bald) = mingw.link_both(&t, &args);
        let warning = format!("skipping incompatible {}/libfoo.dll", dir.display());
        assert!(gnu.contains(&warning), "{gnu}");
        assert!(bald.contains(&warning), "{bald}");
        assert_eq!(mingw.imports(&image).last().unwrap().0, "foo.dll");
    }
}

#[test]
fn i386_dll_exports_take_gnu_ld_names() {
    let Some(mingw) = Mingw::find("i686-w64-mingw32") else {
        eprintln!("skipping: i686 MinGW gcc/binutils not installed");
        return;
    };
    let t = P::new();
    let main = mingw.cc(&t, "main", PROGRAM);
    // gcc exports `mul@8` and `@difference@8` decorated; `--kill-at` drops
    // the decoration, and a stdcall or fastcall reference then imports the
    // plain name through a stdcall fixup.
    for (name, extra) in [("decorated", &[][..]), ("killed", &["-Wl,--kill-at"][..])] {
        let dll = mingw.dll(&t, name, LIBRARY, extra);
        let (image, gnu, bald) = mingw.link_both(&t, &[main.as_os_str(), dll.as_os_str()]);
        let imports = mingw.imports(&image);
        let entries: Vec<&str> = imports
            .last()
            .unwrap()
            .1
            .iter()
            .map(|(_, name)| name.as_str())
            .collect();
        if name == "decorated" {
            assert_eq!(
                entries,
                ["@difference@8", "add", "constant", "mul@8", "value"]
            );
        } else {
            assert_eq!(entries, ["add", "constant", "difference", "mul", "value"]);
            for warning in [
                "resolving _mul@8 by linking to _mul",
                "resolving @difference@8 by linking to _difference",
            ] {
                assert!(gnu.contains(warning), "{gnu}");
                assert!(bald.contains(warning), "{bald}");
            }
        }
        assert_exit(&image, 42);
    }
}

/// An incremental link names the DLL among its inputs: unchanged, it links
/// null; changed, in full.
#[test]
fn incremental_links_follow_dll_changes() {
    let Some(mingw) = Mingw::find("x86_64-w64-mingw32") else {
        eprintln!("skipping: x86_64 MinGW gcc/binutils not installed");
        return;
    };
    let t = P::new();
    let source = "__declspec(dllexport) int add(int a, int b) { return a + b; }\n";
    let dll = mingw.dll(&t, "provider", source, &[]);
    let entry = |body: &str| {
        mingw.cc(
            &t,
            "entry",
            &format!("int add(int, int); int sub(int, int); int entry(void) {{ return {body}; }}"),
        )
    };
    let object = entry("add(40, 2)");
    let link = || {
        let out = Command::new(BALD)
            .args(["--no-fork", "-m", "i386pep", "-e", "entry", "--incremental"])
            .arg("--stats")
            .arg("-o")
            .arg(t.path("app.exe"))
            .arg(&object)
            .arg(&dll)
            .env_remove("BALD_CACHE")
            .output()
            .unwrap();
        stderr(&out)
    };
    link();
    assert!(link().contains("null-link"));
    assert_exit(&t.path("app.exe"), 42);
    // A new export is a new DLL: the link reads it again.
    std::fs::write(
        t.path("provider.c"),
        format!("{source}__declspec(dllexport) int sub(int a, int b) {{ return a - b; }}\n"),
    )
    .unwrap();
    mingw.dll(
        &t,
        "provider",
        &std::fs::read_to_string(t.path("provider.c")).unwrap(),
        &[],
    );
    entry("sub(add(40, 3), 1)");
    let log = link();
    assert!(
        !log.contains("null-link") && !log.contains("patch-link"),
        "{log}"
    );
    assert_exit(&t.path("app.exe"), 42);
    let tables = mingw.imports(&t.path("app.exe"));
    assert_eq!(
        tables.last().unwrap(),
        &(
            "provider.dll".to_owned(),
            vec![(0, "add".to_owned()), (1, "sub".to_owned())]
        )
    );
}
