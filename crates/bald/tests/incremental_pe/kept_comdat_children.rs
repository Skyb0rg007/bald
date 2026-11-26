//! An edit that stops defining a COMDAT another object shares keeps its
//! old copy where it is, with what belongs to it.
use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::export_rva as export;
use bald_test_support_pe::pe::{P, assert_ok, read_at_rva, readobj, stderr, tools};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const TARGET: &str = "x86_64-pc-windows-msvc";

fn link(t: &P, inputs: &[PathBuf], fresh: bool, exports: &[&str]) -> Output {
    let directory = t.path(if fresh { "fresh" } else { "live" });
    std::fs::create_dir_all(&directory).unwrap();
    Command::new(bald_executable())
        .args(["--no-fork", "--stats", "/incremental", "/nodefaultlib", "/entry:entry", "/subsystem:console"])
        .args(exports.iter().map(|name| format!("/export:{name}")))
        .arg(format!("/out:{}", directory.join("app.exe").display()))
        .args(inputs)
        .env_remove("BALD_INTERNAL_TEST_PE_REPLACE")
        .env("BALD_CACHE", if fresh { "0".into() } else { t.path("cache").into_os_string() })
        .output()
        .unwrap()
}

fn header(image: &Path, field: &str) -> u64 {
    let text = readobj(&["--file-headers"], image);
    let line = text.lines().find(|l| l.trim_start().starts_with(field)).unwrap_or_else(|| panic!("no {field}"));
    let value = line.rsplit(':').next().unwrap().trim();
    u64::from_str_radix(value.trim_start_matches("0x"), 16).unwrap()
}

/// The unwind data the exception table gives the function at `rva`.
fn unwind_of(image: &Path, rva: u64) -> Vec<u8> {
    let (table, size) = (header(image, "ExceptionTableRVA"), header(image, "ExceptionTableSize"));
    let records = read_at_rva(image, table, size as usize);
    let record =
        records.as_chunks::<12>().0.iter().find(|r| u64::from(u32::from_le_bytes(r[..4].try_into().unwrap())) == rva);
    let data = u32::from_le_bytes(record.expect("no exception record")[8..12].try_into().unwrap());
    let info = read_at_rva(image, u64::from(data), 4);
    read_at_rva(image, u64::from(data), 4 + 2 * usize::from(info[2]).next_multiple_of(2))
}

#[test]
fn a_kept_comdat_keeps_its_unwind_data() {
    if !tools() {
        return;
    }
    let t = P::new();
    let shared = "__attribute__((noinline)) int leaf(int);\n\
                  __attribute__((noinline)) inline int shared(void) { volatile int z[20]; z[3] = leaf(3); return z[3]; }\n";
    let a = |body: &str| format!("{shared}int ia(void) {{ {body} }}\n");
    let inputs = vec![
        t.cc_flags(
            TARGET,
            "main.c",
            "int ia(void); int ib(void);\nint entry(void) { return ia() * 100 + ib(); }\n",
            &[],
        ),
        t.cc_flags(TARGET, "a.c", &a("return shared();"), &[]),
        t.cc_flags(TARGET, "b.c", &format!("{shared}int ib(void) {{ return shared() * 10; }}\n"), &[]),
        t.cc_flags(TARGET, "c.c", "__attribute__((noinline)) int leaf(int x) { return x + 1; }\n", &[]),
    ];
    assert_ok(&link(&t, &inputs, false, &["shared"]));
    // a.c stops defining `shared`: b.c's copy is the one a full link keeps,
    // and the patch keeps a.c's old one where it was, with its unwind data.
    t.cc_flags(TARGET, "a.c", &a("return 1;"), &[]);
    let live = link(&t, &inputs, false, &["shared"]);
    assert_ok(&live);
    assert_ok(&link(&t, &inputs, true, &["shared"]));
    let image = |fresh| t.path(if fresh { "fresh/app.exe" } else { "live/app.exe" });
    let (patched, full) = (
        unwind_of(&image(false), export(&image(false), "shared")),
        unwind_of(&image(true), export(&image(true), "shared")),
    );
    // Without a handler, the unwind data stays with the kept copy: a patch.
    assert!(stderr(&live).contains("patch-link"), "{}", stderr(&live));
    assert!(patched.iter().any(|&b| b != 0), "{}", stderr(&live));
    assert_eq!(patched, full, "{}", stderr(&live));
}

#[test]
fn a_kept_thread_local_comdat_stays_in_the_tls_template() {
    if !tools() {
        return;
    }
    let t = P::new();
    let tls = r#"typedef unsigned long long u64;
unsigned int _tls_index = 0;
#pragma section(".tls", read, write)
#pragma section(".tls$ZZZ", read, write)
__declspec(allocate(".tls")) char _tls_start = 0;
__declspec(allocate(".tls$ZZZ")) char _tls_end = 0;
struct D { u64 s, e, i, c; unsigned z, ch; };
#pragma section(".rdata$T", read)
__declspec(allocate(".rdata$T")) const struct D _tls_used = { (u64)&_tls_start, (u64)&_tls_end, (u64)&_tls_index, 0, 0, 0 };
"#;
    let tv = "__declspec(selectany) __declspec(thread) int tv = 5;\n";
    let flags = ["-fms-compatibility-version=19.20"];
    let inputs = vec![
        t.cc_flags(TARGET, "tls.c", tls, &flags),
        t.cc_flags(
            TARGET,
            "main.c",
            "int ia(void); int ib(void);\nint entry(void) { return ia() * 100 + ib(); }\n",
            &flags,
        ),
        t.cc_flags(TARGET, "a.c", &format!("{tv}int ia(void) {{ return tv; }}\n"), &flags),
        t.cc_flags(TARGET, "b.c", &format!("{tv}int ib(void) {{ return tv * 2; }}\n"), &flags),
    ];
    assert_ok(&link(&t, &inputs, false, &[]));
    t.cc_flags(TARGET, "a.c", "int ia(void) { return 1; }\n", &flags);
    let live = link(&t, &inputs, false, &[]);
    assert_ok(&live);
    assert_ok(&link(&t, &inputs, true, &[]));
    // The template the loader copies for each thread holds `tv`.
    let template = |fresh| {
        let image = t.path(if fresh { "fresh/app.exe" } else { "live/app.exe" });
        let text = readobj(&["--coff-tls-directory"], &image);
        let field = |name: &str| {
            let line = text.lines().find(|l| l.trim_start().starts_with(name)).unwrap();
            u64::from_str_radix(line.rsplit(':').next().unwrap().trim().trim_start_matches("0x"), 16).unwrap()
        };
        let (start, end) = (field("StartAddressOfRawData"), field("EndAddressOfRawData"));
        read_at_rva(&image, start - 0x140000000, (end - start) as usize)
    };
    assert_eq!(template(false), template(true), "{}", stderr(&live));
}
