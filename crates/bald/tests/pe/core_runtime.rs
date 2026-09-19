//! Windows PE/COFF core and end-to-end runtime tests.

use bald_test_support_pe::pe::*;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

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
        r#"
int global = 100;
static int helper(int x){ return x + global; }
int (*fp)(int) = helper;
int entry(void){ int r = helper(5); return fp(r) + global; }
"#,
    );
    let exe = t.link_bald("e.exe", "entry", &[&o]);

    // Structural: a PE32+ console image whose entry resolved.
    assert_eq!(header_field(&exe, "Magic"), "0x20B", "not PE32+");
    assert!(
        header_field(&exe, "Subsystem").contains("CUI"),
        "not a console subsystem"
    );
    let entry_rva = u64::from_str_radix(
        header_field(&exe, "AddressOfEntryPoint").trim_start_matches("0x"),
        16,
    )
    .unwrap();
    assert!(entry_rva >= 0x1000, "entry RVA looks wrong: {entry_rva:#x}");

    // The base-relocation directory must carry the fp pointer (a DIR64).
    let br = Command::new("llvm-readobj")
        .args(["--coff-basereloc"])
        .arg(&exe)
        .output()
        .unwrap();
    let br = String::from_utf8_lossy(&br.stdout);
    assert!(
        br.contains("DIR64"),
        "no DIR64 base relocation for the function pointer"
    );
}

/// End-to-end: compile with MinGW-w64, link the driver's CRT objects and
/// library sequence directly with bald, and run through the host PE runner. Covers real
/// startup, static archives, import libraries (KERNEL32/msvcrt), and — via the
/// C++ case — that bald's `.pdata` exception directory actually drives SEH
/// unwinding. It also runs native TLS on two threads and loads two Bald DLLs
/// with the same preferred base, proving their exports and base relocations
/// through the Windows loader. Skips unless MinGW and a PE runner are installed.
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
        let compiled = Command::new(cc)
            .args(["-fno-lto", "-O1", "-c"])
            .args(extra)
            .arg(&s)
            .arg("-o")
            .arg(&object)
            .output()
            .unwrap();
        assert!(
            compiled.status.success(),
            "{cc} compile failed:\n{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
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
        let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
        command
            .args(["--no-fork", "-o"])
            .arg(&e)
            .args([&crt2, &crtbegin])
            .arg(format!("-L{}", gcc_lib.display()))
            .arg(format!("-L{}", mingw_lib.display()))
            .arg(&object);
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
        command.arg(&crtend);
        let out = command.output().unwrap();
        assert!(
            out.status.success(),
            "bald link of {src_name} failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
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
    let tls_dir = Command::new("llvm-readobj")
        .arg("--coff-tls-directory")
        .arg(&tls)
        .output()
        .unwrap();
    let tls_dir = String::from_utf8_lossy(&tls_dir.stdout);
    assert!(
        tls_dir.contains("TLSDirectory") && tls_dir.contains("StartAddressOfRawData"),
        "no native PE TLS directory:\n{tls_dir}"
    );
    let (out, code) = run_pe(&tls);
    assert_eq!(out, "tls:42,0\r\n", "TLS was not isolated by thread");
    assert_eq!(code, Some(0), "TLS program failed");

    // 4. Runtime exports + base relocation. Both DLLs have Bald's same default
    // preferred image base and each contains an absolute function pointer.
    // They cannot both load there, so successful calls through both pointers
    // prove that the loader consumed at least one DLL's `.reloc` table.
    let build_dll = |src_name: &str, src: &str, dll_name: &str| -> PathBuf {
        let obj = t.cc(src_name, src);
        let dll = t.path(dll_name);
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-shared", "-e", "DllMain", "-o"])
            .arg(&dll)
            .arg(&obj)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "Bald DLL link failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        dll
    };
    let one = build_dll(
        "one.c",
        r#"
typedef void *HINSTANCE;
typedef unsigned long DWORD;
typedef void *LPVOID;
static int one_bias;
int DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    (void)instance; (void)reserved;
    if (reason == 1) one_bias = 1;
    return 1;
}
static int add_one(int x) { return x + one_bias; }
__declspec(dllexport) int (*one_dispatch)(int) = add_one;
__declspec(dllexport) int call_one(int x) { return one_dispatch(x); }
"#,
        "one.dll",
    );
    let two = build_dll(
        "two.c",
        r#"
typedef void *HINSTANCE;
typedef unsigned long DWORD;
typedef void *LPVOID;
static int two_bias;
int DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    (void)instance; (void)reserved;
    if (reason == 1) two_bias = 2;
    return 1;
}
static int add_two(int x) { return x + two_bias; }
__declspec(dllexport) int (*two_dispatch)(int) = add_two;
__declspec(dllexport) int call_two(int x) { return two_dispatch(x); }
"#,
        "two.dll",
    );
    assert_eq!(
        header_field(&one, "ImageBase"),
        header_field(&two, "ImageBase"),
        "test DLLs need the same preferred base to force relocation"
    );
    for dll in [&one, &two] {
        let relocs = Command::new("llvm-readobj")
            .arg("--coff-basereloc")
            .arg(dll)
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&relocs.stdout).contains("DIR64"),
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

    // Link a second consumer against one.dll's import library. This takes the
    // ordinary loader/IAT path and covers a code import plus an exported data
    // symbol whose value is itself an absolute, base-relocated function
    // pointer.
    let one_lib = t
        .import_lib("one", &["call_one", "one_dispatch"])
        .expect("llvm-dlltool disappeared after the tool probe");
    let imported_obj = t.cc(
        "imported.c",
        r#"
__declspec(dllimport) int call_one(int);
__declspec(dllimport) int (*one_dispatch)(int);
int mainCRTStartup(void) {
    return call_one(41) == 42 && one_dispatch(41) == 42 ? 0 : 33;
}
"#,
    );
    let imported = t.link_bald("imported.exe", "mainCRTStartup", &[&imported_obj, &one_lib]);
    let (out, code) = run_pe(&imported);
    assert!(
        out.is_empty(),
        "freestanding importer wrote output: {out:?}"
    );
    assert_eq!(code, Some(0), "direct DLL imports failed");
}
