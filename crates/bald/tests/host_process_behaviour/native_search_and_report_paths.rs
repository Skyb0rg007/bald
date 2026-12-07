#![cfg(target_os = "linux")]
//! Native library search directories, LTO staging directories, archive
//! members and debug-map paths, by bald and its references.

use crate::native_links::{NativeLinks, bytes, contains, joined, ok, read};
use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_base::bald_as;
use bald_test_support_dynamic::elf_dynamic::gcc_lto_plugin_path;
use bald_test_support_host_tools::{gnu_ld, have};
use bald_test_support_lld::Flavor;
use bald_test_support_macho::image::load_commands;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

#[test]
fn elf_environment_and_rpath_searches_find_native_directories() {
    if !have(&["clang"]) {
        return;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    }
    let t = NativeLinks::new();
    let native_dir = t.native(b"d\xff");
    std::fs::create_dir(&native_dir).unwrap();
    let target = "x86_64-linux-gnu";
    let selected = t.obj(b"selected.o", b".text\n.globl selected\nselected: ret\n", target, &[]);
    let wrapper = t.obj(b"wrapper.o", b".text\n.globl exported\nexported: jmp selected@PLT\n", target, &[]);
    let entry = t.obj(b"entry.o", b".text\n.globl _start\n_start: call exported@PLT; ret\n", target, &[]);
    let library = native_dir.join("libselected.so");
    ok(t.command(gnu_ld()).args(["-shared", "-soname", "libselected.so"]).arg(&selected).arg("-o").arg(&library));
    ok(t.command(gnu_ld()).arg("-shared").arg(&wrapper).arg(&library).args(["-o", "libwrapper.so"]));
    let bald = bald_as(t.root(), "bald");
    let link = |linker: &Path| {
        let mut command = t.command(linker);
        command.env("LD_LIBRARY_PATH", "").env("LD_RUN_PATH", "").arg(&entry).args(["libwrapper.so", "-o", "out"]);
        command
    };
    for variable in ["LD_LIBRARY_PATH", "LD_RUN_PATH"] {
        for linker in [gnu_ld(), bald.clone()] {
            ok(link(&linker).env(variable, &native_dir));
        }
    }
    for option in ["-rpath", "--rpath=", "-rpath-link", "--rpath-link="] {
        let mut command = link(&bald);
        if option.ends_with('=') {
            command.arg(joined(&[option.as_bytes(), bytes(&native_dir)]));
        } else {
            command.arg(option).arg(&native_dir);
        }
        ok(&mut command);
        if !option.contains("link") {
            assert!(contains(&read(&t.root().join("out")), &[bytes(&native_dir), b"\0"].concat()), "{option}");
        }
    }
}

#[test]
fn gcc_lto_staging_under_a_native_tmpdir() {
    if !have(&["gcc", "ar"]) || std::env::consts::ARCH != "x86_64" {
        eprintln!("skipping: requires native x86-64 GCC LTO plugin");
        return;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    }
    let t = NativeLinks::new();
    let native = t.native(b"lto-tmp\xff");
    std::fs::create_dir(&native).unwrap();
    std::fs::write(
        t.root().join("start.c"),
        "extern long chosen(void); __attribute__((noreturn)) void _start(void) { long r=chosen(); \
         __asm__ volatile(\"syscall\"::\"a\"(60L),\"D\"(r):\"rcx\",\"r11\",\"memory\"); __builtin_unreachable(); }\n",
    )
    .unwrap();
    std::fs::write(t.root().join("chosen.c"), "long chosen(void) { return 11; }\n").unwrap();
    let gcc = |source: &str, object: &Path| {
        ok(t.command("gcc")
            .args(["-O2", "-ffreestanding", "-fno-stack-protector", "-fno-pie", "-flto", "-c", source, "-o"])
            .arg(object));
    };
    gcc("start.c", Path::new("start.o"));
    let member = t.native(b"member\xff.o");
    gcc("chosen.c", &member);
    ok(t.command("ar").args(["rcs", "chosen.a"]).arg(&member));
    let ask = |query: &str| String::from_utf8(ok(t.command("gcc").arg(query)).stdout).unwrap().trim().to_owned();
    let wrapper = ask("-print-prog-name=lto-wrapper");
    let Some(plugin) = gcc_lto_plugin_path().filter(|_| Path::new(&wrapper).is_file()) else {
        eprintln!("skipping: GCC LTO plugin or wrapper unavailable");
        return;
    };
    let plugin = plugin.display().to_string();
    for (name, linker) in [("gnu", gnu_ld()), ("bald", bald_as(t.root(), "bald"))] {
        ok(t.command(linker)
            .env("TMPDIR", &native)
            .env("COLLECT_GCC", "gcc")
            .env("COLLECT_GCC_OPTIONS", "'-O2' '-flto' '-fno-pie' '-nostdlib' '-no-pie'")
            .args(["-plugin", &plugin, &format!("-plugin-opt={wrapper}")])
            .arg(format!("-plugin-opt=-fresolution={}", t.root().join(format!("{name}.res")).display()))
            .args(["start.o", "chosen.a", "-o", &format!("{name}.out")]));
        let status = t.command(t.root().join(format!("{name}.out"))).status().unwrap();
        assert_eq!(status.code(), Some(11), "{name}");
    }
}

#[test]
fn wasm_native_thin_archive_members_reach_the_trace_and_reports() {
    if !have(&["clang", "llvm-ar"]) {
        return;
    }
    let t = NativeLinks::new();
    let directory = t.native(b"wasm\xff");
    std::fs::create_dir(&directory).unwrap();
    let member = directory.join(OsStr::from_bytes(b"selected\xff.o"));
    t.cc("wasm.c", "int selected(void) { return 11; }\n", "wasm32", &[], &member);
    for thin in [false, true] {
        let archive = directory.join(if thin { "thin.a" } else { "regular.a" });
        t.llvm_ar(if thin { "rcsT" } else { "rcs" }, &archive, &[&member]);
        for reference in [true, false] {
            let output = ok(t
                .linker(Flavor::WasmLd, reference)
                .args(["--no-entry", "--export=selected", "--trace", "--why-extract=why.txt", "-Map=map.txt"])
                .arg(&archive)
                .args(["-o", "out.wasm"]));
            assert!(contains(&output.stdout, b"selected\xff.o"), "thin={thin} reference={reference}");
            for report in ["why.txt", "map.txt"] {
                let text = read(&t.root().join(report));
                assert!(contains(&text, b"selected\xff.o"), "{report} thin={thin} reference={reference}");
                assert!(!text.contains(&0), "{report} thin={thin} reference={reference}");
            }
        }
        ok(t.linker(Flavor::WasmLd, false)
            .args(["--no-entry", "--export=selected"])
            .arg(&member)
            .args(["-o", "direct.wasm"]));
    }
}

/// The `N_OSO` stab names of the Mach-O image `path`, as bytes.
fn oso_names(path: &Path) -> Vec<Vec<u8>> {
    let data = read(path);
    let symtab = load_commands(&data).into_iter().find(|command| command.cmd == 2).expect("an LC_SYMTAB");
    let [symbols, count, strings] = [8, 12, 16].map(|at| Le::get_at::<u32>(&data, symtab.offset + at) as usize);
    (0..count)
        .map(|index| symbols + index * 16)
        .filter(|entry| data[entry + 4] == 0x66)
        .map(|entry| {
            let name = &data[strings + Le::get_at::<u32>(&data, entry) as usize..];
            name[..name.iter().position(|byte| *byte == 0).unwrap()].to_vec()
        })
        .collect()
}

#[test]
fn macho_debug_map_trace_and_map_name_native_objects_and_members() {
    if !have(&["clang", "llvm-ar"]) {
        return;
    }
    let t = NativeLinks::new();
    let directory = t.native(b"macho\xff");
    std::fs::create_dir(&directory).unwrap();
    let obj = directory.join(OsStr::from_bytes(b"selected\xff.o"));
    t.cc("macho.c", "int selected(void) { return 11; }\n", "x86_64-apple-macosx11.0", &["-g"], &obj);
    let archive = directory.join("libselected.a");
    t.llvm_ar("rcs", &archive, &[&obj]);
    let flags = ["-arch", "x86_64", "-platform_version", "macos", "11.0", "11.0", "-dylib"];
    let flags = [&flags[..], &["-install_name", "/usr/lib/test.dylib", "-no_uuid", "-u", "_selected"]].concat();
    for input in [&obj, &archive] {
        for reference in [true, false] {
            let output = ok(t
                .linker(Flavor::Ld64Lld, reference)
                .args(&flags)
                .args(["-t", "-map", "map.txt"])
                .arg(input)
                .args(["-o", "out.dylib"]));
            let what = format!("{} reference={reference}", input.display());
            assert!(contains(&[output.stdout, output.stderr].concat(), b"macho\xff"), "{what}");
            assert!(contains(&read(&t.root().join("map.txt")), b"selected\xff.o"), "{what}");
            let names = oso_names(&t.root().join("out.dylib"));
            let native = |name: &Vec<u8>| contains(name, b"macho\xff") && contains(name, b"selected\xff.o");
            assert!(names.iter().any(native), "{what}: {names:?}");
            assert!(names.iter().all(|name| !contains(name, "\u{fffd}".as_bytes())), "{what}: {names:?}");
        }
    }
    // A relative object under a native cwd must resolve its absolute N_OSO there.
    let bald = || {
        let mut command = t.linker(Flavor::Ld64Lld, false);
        command.args(&flags);
        command
    };
    ok(bald().current_dir(&directory).arg(obj.file_name().unwrap()).args(["-o", "relative.dylib"]));
    assert!(oso_names(&directory.join("relative.dylib")).contains(&bytes(&obj).to_vec()));
    let prefixed = |prefix: &Path, output: &str| {
        ok(bald().arg("-oso_prefix").arg(joined(&[bytes(prefix), b"/"])).arg(&obj).args(["-o", output]));
        oso_names(&t.root().join(output))
    };
    let relative = obj.strip_prefix(t.root()).unwrap();
    assert!(prefixed(t.root(), "prefix.dylib").contains(&bytes(relative).to_vec()));
    let name = Path::new(obj.file_name().unwrap());
    assert!(prefixed(&directory, "native-prefix.dylib").contains(&bytes(name).to_vec()));
}
