//! Windows PE/COFF core and end-to-end runtime tests.

use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, header_field, hex, pe_command, readobj, run, tools};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// A DLL whose exported `<name>_dispatch` is an absolute (base-relocated)
/// pointer to a function adding the `bias` DllMain stores on attach.
fn dispatch_dll_source(name: &str, bias: i32) -> String {
    format!(
        r"
typedef void *HINSTANCE;
typedef unsigned long DWORD;
typedef void *LPVOID;
static int {name}_bias;
int DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {{
    (void)instance; (void)reserved;
    if (reason == 1) {name}_bias = {bias};
    return 1;
}}
static int add_{name}(int x) {{ return x + {name}_bias; }}
__declspec(dllexport) int (*{name}_dispatch)(int) = add_{name};
__declspec(dllexport) int call_{name}(int x) {{ return {name}_dispatch(x); }}
"
    )
}

#[test]
fn freestanding_object_links_to_valid_pe32plus() {
    if !tools() {
        eprintln!("skipping: clang windows target or llvm-readobj unavailable");
        return;
    }
    let t = P::new();
    // Exercises REL32 (call/RIP-relative), ADDR64 (a function pointer in .data,
    // needing a base relocation) and the .pdata/.xdata ADDR32NB unwind refs.
    let o = t.cc(
        "e.c",
        r"
int global = 100;
static int helper(int x){ return x + global; }
int (*fp)(int) = helper;
int entry(void){ int r = helper(5); return fp(r) + global; }
",
    );
    let exe = t.link_bald("e.exe", "entry", &[&o]);

    // Structural: a PE32+ console image whose entry resolved.
    assert_eq!(header_field(&exe, "Magic"), "0x20B", "not PE32+");
    assert!(
        header_field(&exe, "Subsystem").contains("CUI"),
        "not a console subsystem"
    );
    let entry_rva = hex(&header_field(&exe, "AddressOfEntryPoint"));
    assert!(entry_rva >= 0x1000, "entry RVA looks wrong: {entry_rva:#x}");

    // The base-relocation directory must carry the fp pointer (a DIR64).
    assert!(
        readobj(&["--coff-basereloc"], &exe).contains("DIR64"),
        "no DIR64 base relocation for the function pointer"
    );
}

/// End-to-end MinGW-w64 programs linked by bald with the driver's CRT objects
/// and libraries, run through the host PE runner: CRT startup, Win32 imports,
/// C++ SEH unwinding, native TLS, and two same-base DLLs that must be rebased.
#[test]
fn end_to_end_mingw_crt_program_runs() {
    let have = |c: &str| {
        Command::new(c)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    };
    if !have("x86_64-w64-mingw32-gcc")
        || !have("x86_64-w64-mingw32-g++")
        || !tools()
        || (cfg!(not(windows)) && !have("wine"))
    {
        eprintln!("skipping: mingw-w64, a PE runner, clang COFF, and/or LLVM tools not installed");
        return;
    }
    let t = P::new();
    // Isolated Wine prefix so the test doesn't touch the user's.
    let wp = t.path("wineprefix");
    std::fs::create_dir_all(&wp).unwrap();
    let run_pe = |exe: &Path| -> (String, Option<i32>) {
        let out = pe_command(exe)
            .expect("PE runner")
            .env("WINEPREFIX", &wp)
            // LoadLibrary("one.dll") below should search beside the program,
            // matching a normal Windows application launch.
            .current_dir(t.dir.path())
            .output()
            .expect("run PE image");
        (
            String::from_utf8_lossy(&out.stdout).into_owned(),
            out.status.code(),
        )
    };
    let link = |cc: &str, src_name: &str, src: &str, exe: &str, extra: &[&str]| -> PathBuf {
        let s = t.path(src_name);
        std::fs::write(&s, src).unwrap();
        let object = s.with_extension("o");
        run(Command::new(cc)
            .args(["-fno-lto", "-O1", "-c"])
            .args(extra)
            .arg(&s)
            .arg("-o")
            .arg(&object));
        let find_tool_file = |name: &str| -> Option<PathBuf> {
            let output = Command::new(cc)
                .arg(format!("-print-file-name={name}"))
                .output()
                .ok()?;
            if !output.status.success() {
                return None;
            }
            let path = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
            (path.is_absolute() && path.exists()).then_some(path)
        };
        let tool_file = |name: &str| -> PathBuf {
            find_tool_file(name).unwrap_or_else(|| panic!("{cc} did not locate {name}"))
        };
        let crt2 = tool_file("crt2.o");
        let crtbegin = tool_file("crtbegin.o");
        let crtend = tool_file("crtend.o");
        let gcc_lib = crtbegin.parent().unwrap();
        let mingw_lib = crt2.parent().unwrap();
        let compiler_rt = find_tool_file("libclang_rt.builtins-x86_64.a");
        let e = t.path(exe);
        let mut command = Command::new(bald_executable());
        command
            .args(["--no-fork", "-o"])
            .arg(&e)
            .args([&crt2, &crtbegin])
            .arg(format!("-L{}", gcc_lib.display()))
            .arg(format!("-L{}", mingw_lib.display()))
            .arg(&object);
        // gcc's `-static` links the libraries statically: without it,
        // GNU ld's search (and bald's) prefers `libNAME.dll.a`.
        if extra.contains(&"-static") {
            command.arg("-Bstatic");
        }
        if cc.ends_with("g++") {
            command.arg(if compiler_rt.is_some() {
                "-lc++"
            } else {
                "-lstdc++"
            });
        }
        if let Some(builtins) = &compiler_rt {
            // LLVM-MinGW uses compiler-rt + libunwind where GNU MinGW uses
            // libgcc + libgcc_eh. Mirror the driver's static-library order.
            command
                .arg("-lmingw32")
                .arg(builtins)
                .args([
                    "-lunwind",
                    "-lmoldname",
                    "-lmingwex",
                    "-lmsvcrt",
                    "-ladvapi32",
                    "-lshell32",
                    "-luser32",
                    "-lkernel32",
                    "-lmingw32",
                ])
                .arg(builtins)
                .args([
                    "-lunwind",
                    "-lmoldname",
                    "-lmingwex",
                    "-lmsvcrt",
                    "-lkernel32",
                ]);
        } else {
            command.args([
                "-lmingw32",
                "-lgcc",
                "-lgcc_eh",
                "-lmoldname",
                "-lmingwex",
                "-lmsvcrt",
                "-lkernel32",
                "-lpthread",
                "-ladvapi32",
                "-lshell32",
                "-luser32",
                "-lkernel32",
                "-lmingw32",
                "-lgcc",
                "-lgcc_eh",
                "-lmoldname",
                "-lmingwex",
                "-lmsvcrt",
                "-lkernel32",
            ]);
        }
        run(command.arg(&crtend));
        e
    };

    // 1. A C program through the full CRT + msvcrt/kernel32 imports.
    let hello = link(
        "x86_64-w64-mingw32-gcc",
        "h.c",
        "#include <stdio.h>\nint main(void){ printf(\"bald-win %d\\n\", 7*6); return 3; }\n",
        "h.exe",
        &[],
    );
    let (out, code) = run_pe(&hello);
    assert_eq!(out, "bald-win 42\r\n", "unexpected stdout");
    assert_eq!(code, Some(3), "unexpected exit code");

    // 2. A Win32 API client. This forces real imports from kernel32, user32,
    // advapi32 and shell32, then asks the native loader to bind and run them.
    let win32 = link(
        "x86_64-w64-mingw32-gcc",
        "win32.c",
        r#"
#include <stdio.h>
#include <windows.h>
#include <shlobj.h>
int main(void) {
    HKEY key = NULL;
    LONG registry = RegOpenCurrentUser(KEY_READ, &key);
    if (registry == ERROR_SUCCESS) RegCloseKey(key);
    wchar_t windows_dir[MAX_PATH] = {0};
    HRESULT shell = SHGetFolderPathW(
        NULL, CSIDL_WINDOWS, NULL, SHGFP_TYPE_CURRENT, windows_dir);
    (void)GetSystemMetrics(SM_CLEANBOOT);
    int process_ok = GetCurrentProcessId() != 0;
    int registry_ok = registry == ERROR_SUCCESS;
    int shell_ok = SUCCEEDED(shell) && windows_dir[0] != 0;
    printf("win32:%d,%d,%d\n", process_ok, registry_ok, shell_ok);
    return process_ok && registry_ok && shell_ok ? 0 : 1;
}
"#,
        "win32.exe",
        &[],
    );
    let (out, code) = run_pe(&win32);
    assert_eq!(out, "win32:1,1,1\r\n", "Win32 APIs did not bind correctly");
    assert_eq!(code, Some(0));

    // 3. C++ exceptions — the throw must unwind and be caught (exercises the
    // .pdata/.xdata exception directory bald builds).
    let exc = link(
        "x86_64-w64-mingw32-g++",
        "e.cpp",
        "#include <cstdio>\n#include <stdexcept>\n\
         int deep(int n){ if(!n) throw std::runtime_error(\"boom\"); return deep(n-1); }\n\
         int main(){ try { deep(5); } catch(const std::exception& e){ printf(\"caught:%s\\n\", e.what()); return 0; } return 1; }\n",
        "e.exe",
        &["-static"],
    );
    let (out, code) = run_pe(&exc);
    assert_eq!(out, "caught:boom\r\n", "C++ exception not caught");
    assert_eq!(code, Some(0));

    // 4. Native PE TLS — a new thread must receive the initialized template,
    // and changing its copy must not alter the main thread's copy. This drives
    // the loader through the TLS data directory that points at `_tls_used`.
    let tls = link(
        "x86_64-w64-mingw32-gcc",
        "tls.c",
        r#"
#include <stdint.h>
#include <stdio.h>
#include <windows.h>
__thread int tls_value = 7;
static DWORD WINAPI worker(LPVOID arg) {
    if (tls_value != 7) return 10;
    tls_value = (int)(intptr_t)arg;
    return tls_value == 91 ? 0 : 11;
}
int main(void) {
    tls_value = 42;
    HANDLE thread = CreateThread(NULL, 0, worker, (LPVOID)(intptr_t)91, 0, NULL);
    if (!thread) return 20;
    WaitForSingleObject(thread, INFINITE);
    DWORD worker_code = 99;
    if (!GetExitCodeThread(thread, &worker_code)) return 21;
    CloseHandle(thread);
    printf("tls:%d,%lu\n", tls_value, (unsigned long)worker_code);
    return tls_value == 42 && worker_code == 0 ? 0 : 22;
}
"#,
        "tls.exe",
        &[],
    );
    let tls_dir = readobj(&["--coff-tls-directory"], &tls);
    assert!(
        tls_dir.contains("TLSDirectory") && tls_dir.contains("StartAddressOfRawData"),
        "no native PE TLS directory:\n{tls_dir}"
    );
    let (out, code) = run_pe(&tls);
    assert_eq!(out, "tls:42,0\r\n", "TLS was not isolated by thread");
    assert_eq!(code, Some(0), "TLS program failed");

    // 5. Runtime exports + base relocation: both DLLs share bald's default
    // preferred base, so calling through both dispatch pointers proves the
    // loader applied at least one `.reloc` table.
    let build_dll = |name: &str, bias: i32| -> PathBuf {
        let obj = t.cc(&format!("{name}.c"), &dispatch_dll_source(name, bias));
        let dll = t.path(&format!("{name}.dll"));
        run(Command::new(bald_executable())
            .args(["--no-fork", "-shared", "-e", "DllMain", "-o"])
            .arg(&dll)
            .arg(&obj));
        dll
    };
    let one = build_dll("one", 1);
    let two = build_dll("two", 2);
    assert_eq!(
        header_field(&one, "ImageBase"),
        header_field(&two, "ImageBase"),
        "test DLLs need the same preferred base to force relocation"
    );
    for dll in [&one, &two] {
        assert!(
            readobj(&["--coff-basereloc"], dll).contains("DIR64"),
            "{} has no DIR64 relocation for its dispatch pointer",
            dll.display()
        );
    }
    let loader = link(
        "x86_64-w64-mingw32-gcc",
        "load.c",
        r#"
#include <stdio.h>
#include <windows.h>
typedef int (*unary_fn)(int);
int main(void) {
    HMODULE one = LoadLibraryA("one.dll");
    HMODULE two = LoadLibraryA("two.dll");
    if (!one || !two || one == two) return 30;
    unary_fn call_one = (unary_fn)GetProcAddress(one, "call_one");
    unary_fn call_two = (unary_fn)GetProcAddress(two, "call_two");
    if (!call_one || !call_two) return 31;
    int a = call_one(41);
    int b = call_two(40);
    printf("dll:%d,%d\n", a, b);
    return a == 42 && b == 42 ? 0 : 32;
}
"#,
        "load.exe",
        &[],
    );
    let (out, code) = run_pe(&loader);
    assert_eq!(out, "dll:42,42\r\n", "DLL exports returned wrong values");
    assert_eq!(code, Some(0), "DLL loader/relocation program failed");

    // A second consumer imports one.dll through its import library (IAT path):
    // a code import plus the exported, base-relocated function pointer.
    let one_lib = t
        .import_lib("one", &["call_one", "one_dispatch"])
        .expect("llvm-dlltool disappeared after the tool probe");
    let imported_obj = t.cc(
        "imported.c",
        r"
__declspec(dllimport) int call_one(int);
__declspec(dllimport) int (*one_dispatch)(int);
int mainCRTStartup(void) {
    return call_one(41) == 42 && one_dispatch(41) == 42 ? 0 : 33;
}
",
    );
    let imported = t.link_bald("imported.exe", "mainCRTStartup", &[&imported_obj, &one_lib]);
    let (out, code) = run_pe(&imported);
    assert!(
        out.is_empty(),
        "freestanding importer wrote output: {out:?}"
    );
    assert_eq!(code, Some(0), "direct DLL imports failed");
}

#[test]
fn mingw_gcc_dll_links_like_gnu_ld() {
    let have = |c: &str| {
        Command::new(c)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    };
    if !have("x86_64-w64-mingw32-gcc")
        || !have("x86_64-w64-mingw32-objdump")
        || (cfg!(not(windows)) && !have("wine"))
    {
        eprintln!("skipping: mingw-w64 and/or a PE runner not installed");
        return;
    }
    // MinGW gcc links a DLL with `--enable-auto-image-base`, expects GNU
    // ld's automatic export of every symbol when the code exports none,
    // finds `-lnd` as `libnd.dll.a`, and leaves data a program reads without
    // `dllimport` to auto-import. Drive bald with gcc's own link line and
    // compare with GNU ld.
    let t = P::new();
    let gcc = "x86_64-w64-mingw32-gcc";
    let compile = |name: &str, src: &str| {
        std::fs::write(t.path(name), src).unwrap();
        run(Command::new(gcc)
            .current_dir(t.dir.path())
            .args(["-O1", "-c", name]));
    };
    compile(
        "nd.c",
        "int add(int a, int b) { return a + b; }\nint counter = 7;\n",
    );
    compile(
        "un.c",
        "#include <stdio.h>\nint add(int, int);\nextern int counter;\n\
         int main(void) { printf(\"%d %d\\n\", add(2, 3), counter); return 0; }\n",
    );
    // gcc's collect2 line, with bald in collect2's place.
    let link_with_bald = |args: &[&str]| {
        let out = Command::new(gcc)
            .current_dir(t.dir.path())
            .arg("-###")
            .args(args)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stderr);
        let line = text
            .lines()
            .find(|l| l.contains("collect2"))
            .expect("gcc -### shows the link line");
        // collect2's line quotes some words; none here holds a space.
        let words: Vec<&str> = line
            .split_whitespace()
            .map(|w| w.trim_matches('"'))
            .collect();
        run(Command::new(bald_executable())
            .current_dir(t.dir.path())
            .args(&words[1..]));
    };
    let objdump = |file: &Path| {
        let out = Command::new("x86_64-w64-mingw32-objdump")
            .arg("-p")
            .arg(file)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let image_base = |dump: &str| {
        dump.lines()
            .find(|l| l.starts_with("ImageBase"))
            .map(|l| l.split_whitespace().last().unwrap().to_string())
    };
    let exports = |dump: &str| -> Vec<String> {
        dump.lines()
            .skip_while(|l| !l.contains("[Ordinal/Name Pointer] Table"))
            .skip(1)
            .take_while(|l| !l.trim().is_empty())
            .map(|l| l.split_whitespace().last().unwrap().to_string())
            .collect()
    };
    link_with_bald(&[
        "-shared",
        "nd.o",
        "-o",
        "nd.dll",
        "-Wl,--out-implib,libnd.dll.a",
    ]);
    let ld_dir = t.path("ld");
    std::fs::create_dir_all(&ld_dir).unwrap();
    run(Command::new(gcc)
        .current_dir(&ld_dir)
        .args(["-shared", "../nd.o", "-o", "nd.dll"]));
    let (ours, theirs) = (objdump(&t.path("nd.dll")), objdump(&ld_dir.join("nd.dll")));
    assert_eq!(image_base(&ours), image_base(&theirs));
    assert_eq!(exports(&ours), ["add", "counter"]);
    assert_eq!(exports(&ours), exports(&theirs));
    link_with_bald(&["un.o", "-L.", "-lnd", "-o", "un.exe"]);
    let out = pe_command(&t.path("un.exe"))
        .expect("PE runner")
        .env("WINEPREFIX", t.path("wineprefix"))
        .current_dir(t.dir.path())
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "5 7\r\n");
}

/// Run `gcc`'s own link line for `args` in `dir`, with bald as the linker.
fn gcc_link_with_bald(gcc: &str, dir: &Path, args: &[&str]) {
    run(&mut gcc_bald_command(gcc, dir, args));
}

/// `gcc`'s own link line for `args` in `dir`, with bald as the linker.
fn gcc_bald_command(gcc: &str, dir: &Path, args: &[&str]) -> Command {
    let out = Command::new(gcc)
        .current_dir(dir)
        .arg("-###")
        .args(args)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stderr);
    let line = text
        .lines()
        .find(|l| l.contains("collect2"))
        .expect("gcc -### shows the link line");
    let words: Vec<&str> = line
        .split_whitespace()
        .map(|w| w.trim_matches('"'))
        .filter(|w| !w.starts_with("-plugin") && !w.ends_with("liblto_plugin.so"))
        .collect();
    let mut command = Command::new(bald_executable());
    command.current_dir(dir).args(&words[1..]);
    command
}

#[test]
fn mingw_i386_cxx_program_runs() {
    let gcc = "i686-w64-mingw32-g++";
    let have = Command::new(gcc)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !have || (cfg!(not(windows)) && Command::new("wine").arg("--version").output().is_err()) {
        eprintln!("skipping: i686 mingw-w64 and/or a PE runner not installed");
        return;
    }
    // A 32-bit x86 C++ program through MinGW's own link line: decorated
    // names, PE32 headers and imports, i386 relocations, global
    // constructors, thread-locals, and DWARF unwinding through `.eh_frame`.
    let t = P::new();
    std::fs::write(
        t.path("x.cc"),
        "#include <cstdio>\n#include <stdexcept>\n#include <string>\n\
         struct G { int v; G() : v(7) {} };\nstatic G g;\nthread_local int tl = 5;\n\
         static int deep(int n) { if (n == 0) throw std::runtime_error(\"boom\"); return deep(n - 1); }\n\
         int main() {\n  int score = 0;\n\
           try { deep(4); } catch (const std::exception& e) { if (std::string(e.what()) == \"boom\") score++; }\n\
           tl += 1;\n  std::printf(\"g=%d tl=%d score=%d\\n\", g.v, tl, score);\n  return 0;\n}\n",
    )
    .unwrap();
    run(Command::new(gcc)
        .current_dir(t.dir.path())
        .args(["-O2", "-c", "x.cc"]));
    gcc_link_with_bald(gcc, t.dir.path(), &["-static", "x.o", "-o", "x.exe"]);
    assert_eq!(header_field(&t.path("x.exe"), "Magic"), "0x10B");
    let out = pe_command(&t.path("x.exe"))
        .expect("PE runner")
        .env("WINEPREFIX", t.path("wineprefix"))
        .current_dir(t.dir.path())
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "g=7 tl=6 score=1\r\n");
}

#[test]
fn mingw_i386_dll_exports_c_names_and_takes_stdcall_options() {
    let gcc = "i686-w64-mingw32-gcc";
    let have = |tool: &str| {
        Command::new(tool)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    };
    if !have(gcc)
        || !have("i686-w64-mingw32-objdump")
        || !have("llvm-nm")
        || (cfg!(not(windows)) && !have("wine"))
    {
        eprintln!("skipping: i686 mingw-w64, llvm-nm and/or a PE runner not installed");
        return;
    }
    // GNU ld's i386 DLL: exports under C names (`add`, not `_add`), stdcall
    // ones with `@N` unless `--kill-at`, `--add-stdcall-alias` adding the
    // plain name, GNU ld's auto image base, and an import library whose
    // short imports decorate the names again.
    let t = P::new();
    std::fs::write(
        t.path("nd.c"),
        "int add(int a, int b) { return a + b; }\nint __stdcall mul(int a, int b) { return a * b; }\n\
         int __fastcall fm(int a, int b) { return a - b; }\nint counter = 7;\n",
    )
    .unwrap();
    std::fs::write(
        t.path("un.c"),
        "#include <stdio.h>\nint add(int, int);\nint __stdcall mul(int, int);\n\
         int __fastcall fm(int, int);\nextern int counter;\n\
         int main(void) { printf(\"%d %d %d %d\\n\", add(2, 3), mul(4, 5), fm(9, 1), counter); return 0; }\n",
    )
    .unwrap();
    run(Command::new(gcc)
        .current_dir(t.dir.path())
        .args(["-O1", "-c", "nd.c", "un.c"]));
    let exports = |dll: &str| -> Vec<String> {
        let out = Command::new("i686-w64-mingw32-objdump")
            .arg("-p")
            .arg(t.path(dll))
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .skip_while(|l| !l.contains("[Ordinal/Name Pointer] Table"))
            .skip(1)
            .take_while(|l| !l.trim().is_empty())
            .map(|l| l.split_whitespace().last().unwrap().to_string())
            .collect()
    };
    let dll = |flags: &[&str], name: &str| {
        let mut args = vec!["-shared", "nd.o", "-o", name];
        args.extend_from_slice(flags);
        gcc_link_with_bald(gcc, t.dir.path(), &args);
        exports(name)
    };
    assert_eq!(dll(&[], "plain.dll"), ["@fm@8", "add", "counter", "mul@8"]);
    // Fastcall's leading `@` goes with the `@N`, as GNU ld's lead_at has it;
    // the aliases' import symbols are the plain C names'.
    assert_eq!(
        dll(
            &["-Wl,--add-stdcall-alias", "-Wl,--out-implib,libalias.a"],
            "alias.dll"
        ),
        ["@fm@8", "add", "counter", "fm", "mul", "mul@8"]
    );
    let symbols = run(Command::new("llvm-nm").arg(t.path("libalias.a")));
    let mut defined: Vec<&str> = symbols
        .lines()
        .filter_map(|line| line.strip_prefix("00000000 T "))
        .filter(|name| !name.starts_with("__imp_"))
        .collect();
    defined.sort_unstable();
    assert_eq!(defined, ["@fm@8", "_add", "_fm", "_mul", "_mul@8"]);
    let out = Command::new("i686-w64-mingw32-objdump")
        .arg("-p")
        .arg(t.path("plain.dll"))
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("ImageBase\t\t6"),
        "an auto image base"
    );
    assert_eq!(
        dll(&["-Wl,--kill-at", "-Wl,--out-implib,libnd.dll.a"], "nd.dll"),
        ["add", "counter", "fm", "mul"]
    );
    gcc_link_with_bald(gcc, t.dir.path(), &["un.o", "-L.", "-lnd", "-o", "un.exe"]);
    let out = pe_command(&t.path("un.exe"))
        .expect("PE runner")
        .env("WINEPREFIX", t.path("wineprefix"))
        .current_dir(t.dir.path())
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "5 20 8 7\r\n");
}

/// The `.debug_*` section names and COFF symbol count of `image`.
fn dwarf_and_symbols(objdump: &str, image: &Path) -> (Vec<String>, u64) {
    let headers = run(Command::new(objdump).arg("-h").arg(image));
    let sections = headers
        .split_whitespace()
        .filter(|word| word.starts_with(".debug_"))
        .map(str::to_owned)
        .collect();
    let count = readobj(&["--file-headers"], image)
        .lines()
        .find_map(|line| line.trim().strip_prefix("SymbolCount:"))
        .and_then(|count| count.trim().parse().ok())
        .unwrap_or(0);
    (sections, count)
}

#[test]
fn mingw_images_keep_dwarf_and_a_symbol_table_as_gnu_ld_does() {
    let have = |tool: &str| {
        Command::new(tool)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    };
    if cfg!(not(windows)) && !have("wine") {
        eprintln!("skipping: no PE runner");
        return;
    }
    // A template instantiated in both units: one copy's COMDAT is
    // discarded, and its debug information names address zero.
    let shared = "template <class T> T twice(T v) { return v + v; }\n";
    for arch in ["x86_64", "i686"] {
        let gxx = format!("{arch}-w64-mingw32-g++");
        let objdump = format!("{arch}-w64-mingw32-objdump");
        if !have(&gxx) || !have(&objdump) {
            eprintln!("skipping {arch}: mingw-w64 not installed");
            continue;
        }
        let t = P::new();
        std::fs::write(
            t.path("a.cc"),
            format!("{shared}int fa() {{ return twice(8); }}\n"),
        )
        .unwrap();
        std::fs::write(
            t.path("b.cc"),
            format!(
                "#include <cstdio>\n{shared}int fa();\n\
                 int main() {{ std::printf(\"%d\\n\", fa() + twice(13)); return 0; }}\n"
            ),
        )
        .unwrap();
        for unit in ["a", "b"] {
            run(Command::new(&gxx)
                .current_dir(t.dir.path())
                .args(["-g", "-ffunction-sections", "-c"])
                .arg(format!("{unit}.cc")));
        }
        let link = |extra: &[&str], out: &str| {
            let mut args = vec!["-static", "-g", "a.o", "b.o", "-o", out];
            args.extend_from_slice(extra);
            gcc_link_with_bald(&gxx, t.dir.path(), &args);
            t.path(out)
        };
        let image = link(&[], "g.exe");
        let out = pe_command(&image)
            .expect("PE runner")
            .env("WINEPREFIX", t.path("wineprefix"))
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "42\r\n", "{arch}");
        // GNU ld's sections, with their long names, and named symbols.
        run(Command::new(&gxx)
            .current_dir(t.dir.path())
            .args(["-static", "-g", "a.o", "b.o", "-o", "ld.exe"]));
        let (ours, symbols) = dwarf_and_symbols(&objdump, &image);
        let (theirs, _) = dwarf_and_symbols(&objdump, &t.path("ld.exe"));
        assert_eq!(ours, theirs, "{arch}");
        assert!(
            ours.contains(&".debug_info".to_string()),
            "{arch}: {ours:?}"
        );
        let names = run(Command::new(format!("{arch}-w64-mingw32-nm")).arg(&image));
        // i386 C names carry their leading underscore.
        assert!(
            names
                .lines()
                .any(|l| l.ends_with(" T main") || l.ends_with(" T _main")),
            "{arch}"
        );
        assert!(symbols > 100, "{arch}: {symbols}");
        // The debug sections hold no base relocations: the image's are
        // those of the same link without them.
        let relocs = |image: &Path| {
            readobj(&["--coff-basereloc"], image)
                .matches("Entry {")
                .count()
        };
        assert_eq!(
            relocs(&image),
            relocs(&link(&["-Wl,-S"], "S.exe")),
            "{arch}"
        );
        // -S drops the DWARF, -s the symbol table too.
        assert_eq!(
            dwarf_and_symbols(&objdump, &t.path("S.exe")),
            (Vec::new(), symbols)
        );
        assert_eq!(
            dwarf_and_symbols(&objdump, &link(&["-s"], "s.exe")),
            (Vec::new(), 0)
        );
    }
}

#[test]
fn mingw_images_define_gnu_ld_script_symbols_and_list_the_winning_definitions() {
    let gcc = "x86_64-w64-mingw32-gcc";
    let have = |tool: &str| {
        Command::new(tool)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    };
    if !have(gcc) || (cfg!(not(windows)) && !have("wine")) {
        eprintln!("skipping: x86_64 mingw-w64 and/or a PE runner not installed");
        return;
    }
    let t = P::new();
    // Sizes and settings that do not depend on where the linker put things.
    std::fs::write(
        t.path("r.c"),
        "#include <stdio.h>\n\
         extern char __data_start__[], __data_end__[], __bss_start__[], __bss_end__[];\n\
         extern char __IAT_start__[], __IAT_end__[], ___crt_xi_start__[], ___crt_xi_end__[];\n\
         extern char ___tls_start__[], ___tls_end__[], __section_alignment__[], __dll__[];\n\
         int main(void) {\n\
           printf(\"%d %d %d %d %d %d %d\\n\", (int)(__data_end__ - __data_start__),\n\
                  (int)(__bss_end__ - __bss_start__), (int)(__IAT_end__ - __IAT_start__),\n\
                  (int)(___crt_xi_end__ - ___crt_xi_start__), (int)(___tls_end__ - ___tls_start__),\n\
                  (int)(size_t)__section_alignment__, (int)(size_t)__dll__);\n\
           return 0;\n\
         }\n",
    )
    .unwrap();
    run(Command::new(gcc)
        .current_dir(t.dir.path())
        .args(["-c", "r.c"]));
    gcc_link_with_bald(gcc, t.dir.path(), &["r.o", "-o", "bald.exe"]);
    run(Command::new(gcc)
        .current_dir(t.dir.path())
        .args(["r.o", "-o", "ld.exe"]));
    let output = |name: &str| {
        let out = pe_command(&t.path(name))
            .expect("PE runner")
            .env("WINEPREFIX", t.path("wineprefix"))
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    assert_eq!(output("bald.exe"), output("ld.exe"));
    // The symbol table names the constructor list the program uses (the
    // linker's, in `.ctors`), not libgcc's placeholder it replaced.
    let image = t.path("bald.exe");
    let names = run(Command::new("x86_64-w64-mingw32-nm").arg(&image));
    let list = names
        .lines()
        .find_map(|line| line.strip_suffix(" __CTOR_LIST__"))
        .and_then(|line| u64::from_str_radix(line.split_whitespace().next()?, 16).ok())
        .unwrap();
    let headers = run(Command::new("x86_64-w64-mingw32-objdump")
        .arg("-h")
        .arg(&image));
    let ctors = headers
        .lines()
        .find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.get(1) == Some(&".ctors")).then(|| u64::from_str_radix(fields[3], 16).ok())?
        })
        .unwrap();
    assert_eq!(list, ctors);
    assert_eq!(names.matches(" __CTOR_LIST__\n").count(), 1);
}

#[test]
fn mingw_header_defaults_are_gnu_lds() {
    let have = |tool: &str| {
        Command::new(tool)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    };
    // Version, stack and Characteristics fields; the linker's own version
    // and the (name-hashed) DLL bases differ by design, and sizes follow
    // the layout.
    let fields = |image: &Path| -> Vec<String> {
        const NAMES: [&str; 12] = [
            "Characteristics",
            "Subsystem",
            "MajorOperatingSystemVersion",
            "MinorOperatingSystemVersion",
            "MajorImageVersion",
            "MinorImageVersion",
            "MajorSubsystemVersion",
            "MinorSubsystemVersion",
            "SizeOfStackReserve",
            "SizeOfStackCommit",
            "SizeOfHeapReserve",
            "SizeOfHeapCommit",
        ];
        readobj(&["--file-headers"], image)
            .lines()
            .map(str::trim)
            .filter(|line| {
                NAMES.iter().any(|name| {
                    line.strip_prefix(name)
                        .is_some_and(|rest| rest.starts_with([':', ' ']))
                })
            })
            .map(str::to_owned)
            .collect()
    };
    for arch in ["x86_64", "i686"] {
        let gcc = format!("{arch}-w64-mingw32-gcc");
        if !have(&gcc) {
            eprintln!("skipping {arch}: mingw-w64 not installed");
            continue;
        }
        let t = P::new();
        std::fs::write(t.path("m.c"), "int main(void) { return 0; }\n").unwrap();
        std::fs::write(t.path("d.c"), "int api(int x) { return x + 1; }\n").unwrap();
        for unit in ["m", "d"] {
            run(Command::new(&gcc)
                .current_dir(t.dir.path())
                .args(["-c", &format!("{unit}.c")]));
        }
        // GNU ld's 64-bit emulation alone takes --high-entropy-va.
        let wide = |options: &[&'static str]| -> Vec<&'static str> {
            options
                .iter()
                .copied()
                .filter(|option| arch == "x86_64" || !option.contains("high-entropy-va"))
                .collect()
        };
        // Defaults, a DLL, and a major version alone (the minor keeps GNU
        // ld's default) with an explicit stack; rustc's windows-gnu link
        // line; the emulation's long options with one dash, which are not
        // short-option clusters (`-heap` is not `-h eap`); and its
        // DllCharacteristics and base relocation switches, which imply
        // one another as GNU ld's do.
        for (inputs, extra) in [
            (&["m.o"][..], vec![]),
            (&["-shared", "d.o"][..], vec![]),
            (
                &["m.o"][..],
                vec!["-Wl,--major-subsystem-version,6", "-Wl,--stack,0x300000"],
            ),
            (
                &["m.o"][..],
                wide(&[
                    "-fno-use-linker-plugin",
                    "-Wl,--dynamicbase",
                    "-Wl,--disable-auto-image-base",
                    "-Wl,--high-entropy-va",
                    "-Wl,--nxcompat",
                    "-Wl,--gc-sections",
                    "-no-pie",
                    "-Wl,-O1",
                    "-Wl,--strip-debug",
                ]),
            ),
            (
                &["m.o"][..],
                wide(&[
                    "-Wl,-high-entropy-va,-heap,0x200000,-stack=0x300000",
                    "-Wl,-subsystem,windows,-disable-nxcompat,-tsaware,-no-seh",
                ]),
            ),
            (
                &["-shared", "d.o"][..],
                vec![
                    "-Wl,--disable-reloc-section,--no-isolation,--no-bind",
                    "-Wl,--wdmdriver,--forceinteg,--tsaware,-s",
                ],
            ),
            (
                &["m.o"][..],
                wide(&[
                    "-Wl,--disable-reloc-section,--dynamicbase",
                    "-Wl,--disable-dynamicbase,--high-entropy-va",
                ]),
            ),
        ] {
            let mut args: Vec<&str> = inputs.to_vec();
            args.extend_from_slice(&extra);
            let mut ours = args.clone();
            ours.extend(["-o", "bald.out"]);
            gcc_link_with_bald(&gcc, t.dir.path(), &ours);
            let mut theirs = args.clone();
            theirs.extend(["-o", "ld.out"]);
            run(Command::new(&gcc).current_dir(t.dir.path()).args(&theirs));
            assert_eq!(
                fields(&t.path("bald.out")),
                fields(&t.path("ld.out")),
                "{arch} {args:?}"
            );
        }
        // Without the CRT's DWARF the image has no debug section, which
        // GNU ld flags as debug-stripped without `-S`.
        let ld = format!("{arch}-w64-mingw32-ld");
        if have(&ld) {
            let emulation = if arch == "x86_64" {
                "i386pep"
            } else {
                "i386pe"
            };
            let args = ["-m", emulation, "-dll", "d.o", "-o"];
            run(Command::new(env!("CARGO_BIN_EXE_bald"))
                .current_dir(t.dir.path())
                .args(args)
                .arg("bald.dll"));
            run(Command::new(&ld)
                .current_dir(t.dir.path())
                .args(args)
                .arg("ld.dll"));
            assert_eq!(
                fields(&t.path("bald.dll")),
                fields(&t.path("ld.dll")),
                "{arch} bare DLL"
            );
        }
    }
}

/// GNU ld's `--base-file` (`-base-file` in its PE emulations) lists each
/// base relocation's RVA as a 64-bit word, for dlltool; Bald lists the ones
/// its `.reloc` holds, in address order (GNU ld also lists the absolute
/// relocations of debug sections, which no loader applies).
#[test]
fn mingw_base_file_lists_the_base_relocations() {
    let gcc = "x86_64-w64-mingw32-gcc";
    if Command::new(gcc).arg("--version").output().is_err() || !tools() {
        eprintln!("skipping: mingw-w64 or LLVM tools not installed");
        return;
    }
    let t = P::new();
    std::fs::write(
        t.path("r.c"),
        "int value = 1;\nint *volatile pointer = &value;\nint main(void) { return *pointer; }\n",
    )
    .unwrap();
    run(Command::new(gcc)
        .current_dir(t.dir.path())
        .args(["-c", "r.c"]));
    gcc_link_with_bald(
        gcc,
        t.dir.path(),
        &["r.o", "-Wl,-base-file,r.base", "-o", "r.exe"],
    );
    let bytes = std::fs::read(t.path("r.base")).unwrap();
    let (words, rest) = bytes.as_chunks::<8>();
    assert!(rest.is_empty());
    let words: Vec<u64> = words.iter().map(|word| u64::from_le_bytes(*word)).collect();
    let mut sites: Vec<u64> = readobj(&["--coff-basereloc"], &t.path("r.exe"))
        .lines()
        .collect::<Vec<_>>()
        .windows(2)
        .filter(|pair| pair[0].contains("Type: DIR64"))
        .map(|pair| {
            let address = pair[1].trim().strip_prefix("Address: 0x").unwrap();
            u64::from_str_radix(address, 16).unwrap()
        })
        .collect();
    sites.sort_unstable();
    assert!(!sites.is_empty());
    assert_eq!(words, sites);
}

/// MinGW's `.CRT$XCA`/`.CRT$XCZ` and `.CRT$XIA`/`.CRT$XIZ` bracket the
/// initializers crt2.o's startup runs, `__mingw_pcppinit`/`__mingw_pcinit`
/// among them in `.CRT$XCAA`/`.CRT$XIAA` of an object linked after crt2.o.
/// Sorting by the eight-byte prefix alone left those in input order before
/// the opening bracket, and every program saw argc 0 and a null argv.
#[test]
fn mingw_programs_see_their_arguments() {
    if cfg!(not(windows)) && Command::new("wine").arg("--version").output().is_err() {
        eprintln!("skipping: no PE runner");
        return;
    }
    for arch in ["x86_64", "i686"] {
        let gcc = format!("{arch}-w64-mingw32-gcc");
        if Command::new(&gcc).arg("--version").output().is_err() {
            eprintln!("skipping {arch}: mingw-w64 not installed");
            continue;
        }
        let t = P::new();
        std::fs::write(
            t.path("a.c"),
            "#include <stdio.h>\nint main(int argc, char **argv) {\n\
             printf(\"%d %s %s\\n\", argc, argc > 2 ? argv[1] : \"-\", argc > 2 ? argv[2] : \"-\");\n\
             return 0;\n}\n",
        )
        .unwrap();
        run(Command::new(&gcc)
            .current_dir(t.dir.path())
            .args(["-c", "a.c"]));
        gcc_link_with_bald(&gcc, t.dir.path(), &["a.o", "-o", "a.exe"]);
        let out = pe_command(&t.path("a.exe"))
            .expect("PE runner")
            .env("WINEPREFIX", t.path("wineprefix"))
            .current_dir(t.dir.path())
            .args(["one", "two"])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "3 one two\r\n",
            "{arch}"
        );
    }
}

/// GNU ld links against bald's import libraries: each short import it turns
/// into an object referring to `__IMPORT_DESCRIPTOR_<dll>`, which must come
/// with the descriptor and terminators lld-link /implib writes. Names on
/// either side of the DLL's keep the lookup table's terminator last. A DLL
/// name past the archive header's 15 bytes goes through the `//` table: a
/// truncated one left GNU ld's import tables empty.
#[test]
fn gnu_ld_links_against_bald_import_libraries() {
    if cfg!(not(windows)) && Command::new("wine").arg("--version").output().is_err() {
        eprintln!("skipping: no PE runner");
        return;
    }
    let lld = Command::new("ld.lld").arg("--version").output().is_ok();
    for (arch, dll) in [
        ("x86_64", "mid"),
        ("i686", "mid"),
        ("x86_64", "averylonglibraryname1"),
        ("i686", "averylonglibraryname1"),
    ] {
        let gcc = format!("{arch}-w64-mingw32-gcc");
        if Command::new(&gcc).arg("--version").output().is_err() {
            eprintln!("skipping {arch}: mingw-w64 not installed");
            continue;
        }
        let t = P::new();
        std::fs::write(
            t.path("lib.c"),
            // GCC marks a dllexported variable `-export:"counter",data`.
            "__declspec(dllexport) int aaa(int a) { return a + 1; }\n\
             __declspec(dllexport) int zzz(int a) { return a * 2; }\n\
             __declspec(dllexport) int counter = 7;\n",
        )
        .unwrap();
        std::fs::write(
            t.path("use.c"),
            "#include <stdio.h>\nint aaa(int);\nint zzz(int);\n\
             __declspec(dllimport) extern int counter;\n\
             int main(void) { printf(\"%d %d %d\\n\", aaa(1), zzz(5), counter); return 0; }\n",
        )
        .unwrap();
        run(Command::new(&gcc)
            .current_dir(t.dir.path())
            .args(["-c", "lib.c", "use.c"]));
        gcc_link_with_bald(
            &gcc,
            t.dir.path(),
            &[
                "-shared",
                "lib.o",
                "-o",
                &format!("{dll}.dll"),
                "-Wl,--out-implib,libmid.a",
            ],
        );
        run(Command::new(&gcc)
            .current_dir(t.dir.path())
            .args(["use.o", "-L.", "-lmid", "-o", "gnu.exe"]));
        gcc_link_with_bald(
            &gcc,
            t.dir.path(),
            &["use.o", "-L.", "-lmid", "-o", "bald.exe"],
        );
        let mut exes = vec!["gnu.exe", "bald.exe"];
        if lld {
            run(Command::new(&gcc).current_dir(t.dir.path()).args([
                "-fuse-ld=lld",
                "use.o",
                "-L.",
                "-lmid",
                "-o",
                "lld.exe",
            ]));
            exes.push("lld.exe");
        }
        for exe in exes {
            let out = pe_command(&t.path(exe))
                .expect("PE runner")
                .env("WINEPREFIX", t.path("wineprefix"))
                .current_dir(t.dir.path())
                .output()
                .unwrap();
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                "2 10 7\r\n",
                "{arch} {dll} {exe}"
            );
        }
    }
}

/// GNU ld's i386 stdcall fixup: a cdecl reference to a stdcall definition
/// (and a stdcall reference to a cdecl one) resolves, with a warning unless
/// `--enable-stdcall-fixup` asked for it; `--disable-stdcall-fixup` leaves
/// the reference undefined.
#[test]
fn mingw_i386_references_take_the_stdcall_fixup() {
    let gcc = "i686-w64-mingw32-gcc";
    if Command::new(gcc).arg("--version").output().is_err()
        || (cfg!(not(windows)) && Command::new("wine").arg("--version").output().is_err())
    {
        eprintln!("skipping: i686 mingw-w64 and/or a PE runner not installed");
        return;
    }
    let t = P::new();
    std::fs::write(
        t.path("use.c"),
        "#include <stdio.h>\nint loc2(int a);\nint __stdcall cd(int a);\n\
         int main(void) { printf(\"%d %d\\n\", loc2(4), cd(5)); return 0; }\n",
    )
    .unwrap();
    std::fs::write(
        t.path("def.c"),
        "int __stdcall loc2(int a) { return a * 3; }\nint cd(int a) { return a + 1; }\n",
    )
    .unwrap();
    run(Command::new(gcc)
        .current_dir(t.dir.path())
        .args(["-c", "use.c", "def.c"]));
    let link = |flag: &str| {
        let mut args = vec!["use.o", "def.o", "-o", "a.exe"];
        args.extend((!flag.is_empty()).then_some(flag));
        let out = gcc_bald_command(gcc, t.dir.path(), &args).output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (ok, stderr) = link("");
    assert!(ok, "{stderr}");
    assert!(
        stderr.contains("resolving _loc2 by linking to _loc2@4"),
        "{stderr}"
    );
    assert!(
        stderr.contains("resolving _cd@4 by linking to _cd"),
        "{stderr}"
    );
    let out = pe_command(&t.path("a.exe"))
        .expect("PE runner")
        .env("WINEPREFIX", t.path("wineprefix"))
        .current_dir(t.dir.path())
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "12 6\r\n");
    let (ok, stderr) = link("-Wl,--enable-stdcall-fixup");
    assert!(ok && !stderr.contains("resolving"), "{stderr}");
    let (ok, stderr) = link("-Wl,--disable-stdcall-fixup");
    assert!(!ok && stderr.contains("undefined symbol"), "{stderr}");
}

/// GNU ld's stdcall fixup for exports: a `.def` export of `fadd` with only
/// the fastcall `@fadd@8` defined exports that function as `fadd`.
#[test]
fn mingw_def_exports_find_fastcall_definitions() {
    let gcc = "i686-w64-mingw32-gcc";
    if Command::new(gcc).arg("--version").output().is_err() {
        eprintln!("skipping: i686 mingw-w64 not installed");
        return;
    }
    let t = P::new();
    std::fs::write(
        t.path("l.c"),
        "int __fastcall fadd(int a, int b) { return a + b; }\n",
    )
    .unwrap();
    std::fs::write(t.path("f.def"), "LIBRARY f.dll\nEXPORTS\nfadd\n").unwrap();
    run(Command::new(gcc)
        .current_dir(t.dir.path())
        .args(["-c", "l.c"]));
    gcc_link_with_bald(
        gcc,
        t.dir.path(),
        &["-shared", "l.o", "f.def", "-o", "b.dll"],
    );
    run(Command::new(gcc)
        .current_dir(t.dir.path())
        .args(["-shared", "l.o", "f.def", "-o", "g.dll"]));
    let exports = |dll: &str| {
        readobj(&["--coff-exports"], &t.path(dll))
            .lines()
            .filter(|line| line.contains("Name:") || line.contains("RVA:"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(exports("b.dll").len(), 2);
    assert_eq!(exports("b.dll")[0], exports("g.dll")[0]);
}

/// A GNU-style library search skips a library for the other machine, as
/// GNU ld does ("skipping incompatible"), and an i386 link knows it is one
/// from `-m i386pe` or its archives alone, and names its entry so.
#[test]
fn mingw_library_search_skips_other_machines() {
    if cfg!(not(windows)) && Command::new("wine").arg("--version").output().is_err() {
        eprintln!("skipping: no PE runner");
        return;
    }
    let have = |gcc: &str| Command::new(gcc).arg("--version").output().is_ok();
    if !have("x86_64-w64-mingw32-gcc") || !have("i686-w64-mingw32-gcc") {
        eprintln!("skipping: mingw-w64 not installed");
        return;
    }
    let t = P::new();
    std::fs::write(t.path("foo.c"), "int foo(void) { return 7; }\n").unwrap();
    std::fs::write(
        t.path("main.c"),
        "int foo(void);\nint main(void) { return foo(); }\n",
    )
    .unwrap();
    std::fs::write(t.path("crt.c"), "int mainCRTStartup(void) { return 5; }\n").unwrap();
    for (arch, other) in [("x86_64", "i686"), ("i686", "x86_64")] {
        for (cc, dir) in [(arch, "own"), (other, "other")] {
            let dir = t.path(&format!("{arch}-{dir}"));
            std::fs::create_dir_all(&dir).unwrap();
            run(Command::new(format!("{cc}-w64-mingw32-gcc"))
                .current_dir(&dir)
                .args(["-c", "../foo.c"]));
            run(Command::new(format!("{cc}-w64-mingw32-ar"))
                .current_dir(&dir)
                .args(["rcs", "libfoo.a", "foo.o"]));
        }
        let gcc = format!("{arch}-w64-mingw32-gcc");
        run(Command::new(&gcc)
            .current_dir(t.dir.path())
            .args(["-c", "main.c"]));
        let exe = format!("{arch}.exe");
        let out = gcc_bald_command(
            &gcc,
            t.dir.path(),
            &[
                "main.o",
                &format!("-L{arch}-other"),
                &format!("-L{arch}-own"),
                "-lfoo",
                "-o",
                &exe,
            ],
        )
        .output()
        .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{arch}: {stderr}");
        assert!(stderr.contains("skipping incompatible"), "{arch}: {stderr}");
        let code = pe_command(&t.path(&exe))
            .expect("PE runner")
            .env("WINEPREFIX", t.path("wineprefix"))
            .current_dir(t.dir.path())
            .status()
            .unwrap()
            .code();
        assert_eq!(code, Some(7), "{arch}");
    }
    // The entry of an i386 link of an archive alone is `_mainCRTStartup`.
    run(Command::new("i686-w64-mingw32-gcc")
        .current_dir(t.dir.path())
        .args(["-c", "crt.c"]));
    run(Command::new("i686-w64-mingw32-ar")
        .current_dir(t.dir.path())
        .args(["rcs", "libcrt.a", "crt.o"]));
    run(Command::new(bald_executable())
        .current_dir(t.dir.path())
        .args(["-o", "crt.exe", "libcrt.a"]));
    let code = pe_command(&t.path("crt.exe"))
        .expect("PE runner")
        .env("WINEPREFIX", t.path("wineprefix"))
        .status()
        .unwrap()
        .code();
    assert_eq!(code, Some(5));
}

/// A C++ inline function's `.debug_frame$<name>` is a COMDAT like its code:
/// the copies that lose selection go with it, as GNU ld drops them, rather
/// than leaving duplicate FDEs for address zero.
#[test]
fn mingw_dwarf_of_discarded_comdats_is_dropped() {
    let gxx = "x86_64-w64-mingw32-g++";
    let objdump = "x86_64-w64-mingw32-objdump";
    let have = |tool: &str| Command::new(tool).arg("--version").output().is_ok();
    if !have(gxx) || !have(objdump) {
        eprintln!("skipping: x86_64 mingw-w64 not installed");
        return;
    }
    let t = P::new();
    std::fs::write(
        t.path("a.cc"),
        "inline int f(int x) { return x * 3; }\nint a(int x) { return f(x); }\n",
    )
    .unwrap();
    std::fs::write(
        t.path("b.cc"),
        "inline int f(int x) { return x * 3; }\nint b(int x) { return f(x); }\n\
         int a(int);\nint main() { return a(1) + b(2); }\n",
    )
    .unwrap();
    run(Command::new(gxx)
        .current_dir(t.dir.path())
        .args(["-g", "-O0", "-c", "a.cc", "b.cc"]));
    let frames = |image: &str| {
        let out = run(Command::new(objdump)
            .arg("--dwarf=frames")
            .arg(t.path(image)));
        let fdes: Vec<String> = out
            .lines()
            .filter(|line| line.contains(" FDE "))
            .map(|line| line.split("pc=").nth(1).unwrap_or("").to_owned())
            .collect();
        fdes
    };
    for gc in [&[][..], &["-Wl,--gc-sections"]] {
        let mut args = vec!["-g", "a.o", "b.o"];
        args.extend_from_slice(gc);
        let mut ours = args.clone();
        ours.extend(["-o", "bald.exe"]);
        gcc_link_with_bald(gxx, t.dir.path(), &ours);
        let mut theirs = args.clone();
        theirs.extend(["-o", "ld.exe"]);
        run(Command::new(gxx).current_dir(t.dir.path()).args(&theirs));
        let (ours, theirs) = (frames("bald.exe"), frames("ld.exe"));
        assert_eq!(ours.len(), theirs.len(), "{gc:?}: {ours:?}");
        assert!(
            !ours.iter().any(|pc| pc.starts_with("0000000000000000")),
            "{gc:?}: {ours:?}"
        );
    }
}
