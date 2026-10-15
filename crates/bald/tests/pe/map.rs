//! `/LLDMAP`, `/MAP` and GNU `-Map` link maps for PE links.

use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{P, assert_ok, bald, has, hex, read_at_rva, read_u32, tools};
use std::{fs, path::Path, process::Command};

/// (name, size of raw data, raw-data offset, relocation count) of each
/// section of a plain COFF object.
fn coff_sections(object: &[u8]) -> Vec<(String, usize, usize, u16)> {
    let count = u16::from_le_bytes([object[2], object[3]]) as usize;
    let optional = u16::from_le_bytes([object[16], object[17]]) as usize;
    (0..count)
        .map(|index| {
            let header = &object[20 + optional + 40 * index..][..40];
            let name = &header[..8];
            let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(8)];
            (
                String::from_utf8(name.to_vec()).unwrap(),
                read_u32(header, 16) as usize,
                read_u32(header, 20) as usize,
                u16::from_le_bytes([header[32], header[33]]),
            )
        })
        .collect()
}

/// A map line's address and size fields, and what follows them.
fn fields(line: &str) -> (u64, u64, &str) {
    (hex(&line[..8]), hex(&line[9..17]), &line[24..])
}

#[test]
fn lldmap_lists_contributions_where_the_image_holds_them() {
    if !tools() || !has("llvm-lib") {
        eprintln!("skipping: clang windows target, llvm-readobj or llvm-lib unavailable");
        return;
    }
    let t = P::new();
    let a = t.cc(
        "a.c",
        "int helper(int); int libfn(int);\n\
         const char message[] = \"map me\";\n\
         int main(void) { return helper(message[1]) + libfn(2); }\n",
    );
    let b = t.cc(
        "b.c",
        "unsigned char table_b[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};\n\
         int helper(int x) { return x + table_b[3]; }\n",
    );
    let c = t.cc(
        "c.c",
        "const unsigned char table_c[] = {0xc0, 0xff, 0xee, 0x11, 0x22};\n\
         int libfn(int x) { return x * table_c[x]; }\n",
    );
    let lib = t.llvm_lib("member.lib", &[&c]);
    let exe = t.path("m.exe");
    let map = t.path("m.lld.map");
    let mut link = bald("main", &exe);
    link.args([&a, &b, &lib])
        .arg(format!("/lldmap:{}", map.display()));
    assert_ok(&link.output().unwrap());
    let text = fs::read_to_string(&map).unwrap();
    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some("Address  Size     Align Out     In      Symbol")
    );

    let image = fs::read(&exe).unwrap();
    let objects = [(&a, "a.obj"), (&b, "b.obj"), (&c, "c.obj")];
    let mut compared = Vec::new();
    let mut seen_main = None;
    let mut section_end = 0;
    for line in lines {
        let (address, size, rest) = fields(line);
        if let Some(symbol) = rest.strip_prefix("                ") {
            if symbol == "main" {
                seen_main = Some(address);
            }
            continue;
        }
        let Some(input) = rest.strip_prefix("        ") else {
            // An output section: its contributions lie within it.
            section_end = address + size;
            continue;
        };
        assert!(address + size <= section_end, "{line}");
        let (file, section) = input.split_once(":(").unwrap();
        let section = section.strip_suffix(')').unwrap();
        // Archive members are named as lld names them: by member name.
        assert!(!file.contains("member.lib"), "{line}");
        let (path, _) = objects
            .iter()
            .find(|(path, _)| Path::new(file) == **path)
            .unwrap_or_else(|| panic!("unexpected input {file}"));
        let object = fs::read(path).unwrap();
        let (_, raw_size, raw, relocations) = coff_sections(&object)
            .into_iter()
            .find(|(name, ..)| name == section)
            .unwrap();
        assert_eq!(size, raw_size as u64, "{line}");
        if relocations == 0 && raw != 0 && size != 0 {
            assert_eq!(
                read_at_rva(&exe, address, raw_size),
                object[raw..raw + raw_size],
                "{line}"
            );
            compared.push(format!("{}:({section})", file.rsplit('/').next().unwrap()));
        }
    }
    for wanted in ["b.obj:(.data)", "c.obj:(.rdata)", "a.obj:(.rdata)"] {
        assert!(
            compared.iter().any(|seen| seen == wanted),
            "{compared:?}\n{text}"
        );
    }
    let entry = read_u32(&image, read_u32(&image, 0x3c) as usize + 24 + 16);
    assert_eq!(seen_main, Some(u64::from(entry)), "{text}");

    // GNU `-Map` writes the same map; `/MAP` link.exe's format.
    let slash_map = t.path("slash.map");
    let mut link = bald("main", &t.path("slash.exe"));
    link.args([&a, &b, &lib])
        .arg(format!("/MAP:{}", slash_map.display()));
    assert_ok(&link.output().unwrap());
    let gnu_map = t.path("gnu.map");
    let mut link = bald("main", &t.path("gnu.exe"));
    link.args([&a, &b, &lib])
        .arg(format!("-Map={}", gnu_map.display()));
    assert_ok(&link.output().unwrap());
    assert_eq!(fs::read_to_string(&gnu_map).unwrap(), text);
    let slash = fs::read_to_string(&slash_map).unwrap();
    assert!(slash.starts_with(" slash\n\n Timestamp is "), "{slash}");
    assert!(slash.contains("Publics by Value"), "{slash}");
}

/// Invoked as `lld-link`, a bare `/map` or `/lldmap` writes beside the
/// output with its extension replaced by `.map`: `/map` in link.exe's
/// format, `/lldmap` in lld's.
#[test]
fn lld_link_map_defaults_beside_the_output() {
    if !tools() {
        eprintln!("skipping: clang windows target or llvm-readobj unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc("main.c", "int main(void) { return 42; }\n");
    let driver = t.path("lld-link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &driver).unwrap();
    #[cfg(not(unix))]
    fs::copy(bald_test_support_base::bald_executable(), &driver).unwrap();
    for (option, output) in [("/map", "plain.exe"), ("/LldMap", "upper.exe")] {
        let output = t.path(output);
        let status = Command::new(&driver)
            .args(["/nologo", "/entry:main", "/subsystem:console", "--no-fork"])
            .arg(format!("/out:{}", output.display()))
            .arg(&object)
            .arg(option)
            .output()
            .unwrap();
        assert_ok(&status);
        let map = fs::read_to_string(output.with_extension("map")).unwrap();
        if option == "/map" {
            assert!(map.contains(" .text                   CODE\n"), "{map}");
            assert!(map.contains("       main      "), "{map}");
        } else {
            assert!(map.contains(" .text\n"), "{map}");
            assert!(map.lines().any(|line| line.ends_with(" main")), "{map}");
        }
    }
}

/// `/NOENTRY` builds a DLL with no entry point (and is refused without
/// `/DLL`, as by lld-link); `/DEMANGLE:NO` keeps the map's names as the
/// objects spell them, where the default demangles them.
#[test]
fn lld_link_noentry_and_demangle_no() {
    if !tools() {
        eprintln!("skipping: clang windows target or llvm-readobj unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc(
        "lib.c",
        "int twice(int x) __asm__(\"_Z5twicei\");\nint twice(int x) { return 2 * x; }\n",
    );
    let driver = t.path("lld-link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &driver).unwrap();
    #[cfg(not(unix))]
    fs::copy(bald_test_support_base::bald_executable(), &driver).unwrap();
    for (demangle, shown) in [
        (&["/demangle:no"][..], " _Z5twicei"),
        (&[][..], " twice(int)"),
    ] {
        let image = t.path("lib.dll");
        let status = Command::new(&driver)
            .args([
                "/nologo",
                "/dll",
                "/noentry",
                "/export:_Z5twicei",
                "--no-fork",
            ])
            .args(demangle)
            .arg(format!("/out:{}", image.display()))
            .arg(format!("/lldmap:{}", t.path("lib.map").display()))
            .arg(&object)
            .output()
            .unwrap();
        assert_ok(&status);
        let headers = Command::new("llvm-readobj")
            .arg("--file-headers")
            .arg(&image)
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&headers.stdout).contains("AddressOfEntryPoint: 0x0"),
            "a /NOENTRY DLL has an entry point"
        );
        let map = fs::read_to_string(t.path("lib.map")).unwrap();
        assert!(
            map.lines().any(|line| line.ends_with(shown)),
            "{shown}: {map}"
        );
    }
    let exe = Command::new(&driver)
        .args(["/nologo", "/noentry", "--no-fork"])
        .arg(format!("/out:{}", t.path("lib.exe").display()))
        .arg(&object)
        .output()
        .unwrap();
    assert!(!exe.status.success(), "/NOENTRY without /DLL linked");
}

/// `/LLDMAP` demangles MSVC names as lld-link does, prints an `__imp_`
/// name as `__declspec(dllimport)` and leaves malformed names mangled.
#[test]
fn lldmap_demangles_msvc_names() {
    if !tools() {
        eprintln!("skipping: clang windows target or llvm-readobj unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc(
        "names.c",
        "int f(int x, char *p) __asm__(\"?f@ns@@YAHHPEAD@Z\");\n\
         int f(int x, char *p) { return x + (p != 0); }\n\
         int count __asm__(\"?count@?$Box@N@@2HA\") = 3;\n\
         int bad __asm__(\"?bad@@\") = 4;\n\
         int *imp __asm__(\"__imp_?g@@YAXXZ\") = &count;\n\
         int main(void) { return f(count, 0) + bad + *imp; }\n",
    );
    let map = t.path("names.map");
    let mut link = bald("main", &t.path("names.exe"));
    link.arg(&object).arg(format!("/lldmap:{}", map.display()));
    assert_ok(&link.output().unwrap());
    let text = fs::read_to_string(&map).unwrap();
    for name in [
        "int __cdecl ns::f(int, char *)",
        "public: static int Box<double>::count",
        "?bad@@",
        "__declspec(dllimport) void __cdecl g(void)",
        "main",
    ] {
        assert!(
            text.lines().any(|line| line.ends_with(&format!(" {name}"))),
            "{name}: {text}"
        );
    }
}

/// A section whose characteristics give no alignment (cvtres's resource
/// sections, say) takes COFF's default of 16, as lld-link and link.exe give
/// it, not 1: its data keeps the alignment its producer assumed. The legacy
/// TYPE_NO_PAD bit still means 1.
#[test]
fn sections_without_an_alignment_take_the_coff_default() {
    if !tools() {
        eprintln!("skipping: clang windows target or llvm-readobj unavailable");
        return;
    }
    let t = P::new();
    let first = t.cc(
        "first.s",
        ".text\n.globl main\nmain:\nleaq aligned(%rip), %rax\nleaq packed(%rip), %rax\nret\n\
         .data\n.byte 1\n",
    );
    let second = t.cc(
        "second.s",
        ".section .data,\"dw\"\n.globl aligned\naligned:\n.quad 42\n\
         .section .data$p,\"dw\"\n.globl packed\npacked:\n.byte 7\n",
    );
    // Clear each section's ALIGN nibble; set TYPE_NO_PAD on `.data$p`.
    let mut object = fs::read(&second).unwrap();
    for (index, (name, ..)) in coff_sections(&object).into_iter().enumerate() {
        let at = 20 + 40 * index + 36;
        let flags = read_u32(&object, at) & !0x00f0_0000 | if name == ".data$p" { 8 } else { 0 };
        object[at..at + 4].copy_from_slice(&flags.to_le_bytes());
    }
    fs::write(&second, object).unwrap();
    let map = t.path("align.map");
    let mut link = bald("main", &t.path("align.exe"));
    link.args([&first, &second])
        .arg(format!("/lldmap:{}", map.display()));
    assert_ok(&link.output().unwrap());
    let text = fs::read_to_string(&map).unwrap();
    let address = |name: &str| {
        text.lines()
            .find(|line| line.ends_with(&format!(" {name}")))
            .map(|line| fields(line).0)
            .unwrap_or_else(|| panic!("{name}: {text}"))
    };
    assert_eq!(address("aligned") % 16, 0, "{text}");
    assert_eq!(address("packed"), address("aligned") + 8, "{text}");
}

/// GNU ld gives an input section without an alignment BFD's target
/// default instead: 4 bytes for i386 PE, 16 for x86-64. GNU-style links
/// place such a section where i686- or x86_64-w64-mingw32-ld does.
#[test]
fn gnu_style_sections_without_an_alignment_take_bfds_default() {
    let t = P::new();
    for (arch, emulation) in [("i686", "i386pe"), ("x86_64", "i386pep")] {
        let [as_, ld, nm] = ["as", "ld", "nm"].map(|tool| format!("{arch}-w64-mingw32-{tool}"));
        if !has(&as_) || !has(&ld) {
            eprintln!("skipping: {arch} mingw binutils unavailable");
            continue;
        }
        let source = t.path(&format!("gnu_align_{arch}.s"));
        fs::write(
            &source,
            ".section .rdata$a,\"dr\"\n.byte 1\n\
             .section .rdata$b,\"dr\"\n.globl blob\nblob: .long 0x11223344\n\
             .text\n.globl mainCRTStartup, _mainCRTStartup\n\
             mainCRTStartup:\n_mainCRTStartup:\nret\n",
        )
        .unwrap();
        let object = t.path(&format!("gnu_align_{arch}.o"));
        assert_ok(
            &Command::new(&as_)
                .arg("-o")
                .arg(&object)
                .arg(&source)
                .output()
                .unwrap(),
        );
        let mut bytes = fs::read(&object).unwrap();
        for (index, (name, ..)) in coff_sections(&bytes).into_iter().enumerate() {
            if name.starts_with(".rdata") {
                let at = 20 + 40 * index + 36;
                let flags = read_u32(&bytes, at) & !0x00f0_0000;
                bytes[at..at + 4].copy_from_slice(&flags.to_le_bytes());
            }
        }
        fs::write(&object, bytes).unwrap();
        let blob = |image: &Path| {
            let symbols = Command::new(&nm).arg(image).output().unwrap();
            String::from_utf8_lossy(&symbols.stdout)
                .lines()
                .find(|line| line.ends_with(" blob"))
                .map(str::to_owned)
                .unwrap_or_else(|| panic!("no blob in {}", image.display()))
        };
        let gnu = t.path(&format!("gnu_align_{arch}_ld.exe"));
        assert_ok(
            &Command::new(&ld)
                .arg("-o")
                .arg(&gnu)
                .arg(&object)
                .output()
                .unwrap(),
        );
        let ours = t.path(&format!("gnu_align_{arch}_bald.exe"));
        assert_ok(
            &Command::new(bald_test_support_base::bald_executable())
                .args(["--no-fork", "-m", emulation, "-o"])
                .arg(&ours)
                .arg(&object)
                .output()
                .unwrap(),
        );
        assert_eq!(blob(&ours), blob(&gnu), "{arch}");
    }
}

/// `/MAP` writes link.exe's map format as lld-link 23 does: the header,
/// each output section's runs of input sections, the publics (globals,
/// import pointers, absolute and linker-defined symbols) with their
/// `library:object`, the entry point, the static symbols and, with
/// `/MAPINFO:EXPORTS`, the exports. Bald wrote `/LLDMAP`'s format for it.
/// Bald lays sections out differently, so addresses are left out of the
/// comparison.
#[test]
fn map_writes_link_exe_format_as_lld_link() {
    if !tools() || !has("llvm-dlltool") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc(
        "app.c",
        "static int scaled(int x) { return x * 3; }\n\
         int counter = 5; const int limit = 7; static int buffer[100];\n\
         __declspec(dllimport) int __stdcall GetLastError(void);\n\
         int *storage(void) { return buffer; }\n\
         __declspec(dllexport) int entry(void) {\n\
           return scaled(counter) + limit + GetLastError();\n\
         }\n",
    );
    let def = t.path("k.def");
    fs::write(&def, "LIBRARY kernel32.dll\nEXPORTS\n GetLastError\n").unwrap();
    let library = t.path("k.lib");
    let mut dlltool = Command::new("llvm-dlltool");
    dlltool
        .args(["-m", "i386:x86-64", "-d"])
        .arg(&def)
        .arg("-l")
        .arg(&library);
    assert_ok(&dlltool.output().unwrap());
    let mut maps = Vec::new();
    for tag in ["bald", "lld"] {
        let mut command = if tag == "bald" {
            let mut command = Command::new(bald_test_support_base::bald_executable());
            command.arg("--no-fork");
            command
        } else {
            reference_lld(Flavor::LldLink)
        };
        let map = t.path(&format!("{tag}.map"));
        command
            .args(["/entry:entry", "/subsystem:console", "/mapinfo:exports"])
            .arg(format!("/out:{}", t.path("app.exe").display()))
            .arg(format!("/map:{}", map.display()))
            .args([&object, &library]);
        assert_ok(&command.output().unwrap());
        maps.push(fs::read_to_string(map).unwrap());
    }
    // Each line with its addresses left out: `section:offset` and
    // `Rva+Base` columns, and the timestamp.
    let normal = |map: &str| -> Vec<String> {
        let mut lines: Vec<String> = map
            .lines()
            .map(|line| {
                let mut words: Vec<&str> = line.split_whitespace().collect();
                if words
                    .first()
                    .is_some_and(|word| word.len() == 13 && word.as_bytes()[4] == b':')
                {
                    words.remove(0);
                    // The section table's length; a symbol's address.
                    let at = if words.last() == Some(&"CODE") || words.last() == Some(&"DATA") {
                        0
                    } else {
                        1
                    };
                    if words.len() > at {
                        words.remove(at);
                    }
                }
                if line.starts_with(" Timestamp is ") || line.starts_with(" entry point at") {
                    words.truncate(2);
                }
                words.join(" ")
            })
            .collect();
        // The section table follows the layout, which differs.
        let start = lines
            .iter()
            .position(|l| l.starts_with("Start Length"))
            .unwrap();
        let end = lines
            .iter()
            .position(|l| l.starts_with("Address Publics"))
            .unwrap();
        lines.drain(start + 1..end);
        lines.sort();
        lines
    };
    assert_eq!(
        normal(&maps[0]),
        normal(&maps[1]),
        "{}\n{}",
        maps[0],
        maps[1]
    );
    for line in [
        " Preferred load address is 0000000140000000\n",
        " Start         Length     Name                   Class\n",
        "\n  Address         Publics by Value              Rva+Base               Lib:Object\n\n",
        "\n Static symbols\n\n",
        "\n Exports\n\n  ordinal    name\n\n        1    entry\n",
    ] {
        assert!(maps[0].contains(line), "{line}: {}", maps[0]);
    }
    let symbol = maps[0]
        .lines()
        .find(|line| line.contains(" __imp_GetLastError "))
        .unwrap();
    assert!(symbol.ends_with("     k:kernel32.dll"), "{symbol}");
    assert!(
        maps[0].contains(" .text                   CODE\n"),
        "{}",
        maps[0]
    );
}
