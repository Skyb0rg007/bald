use bald_test_support_pe::pe::*;
use std::{
    path::Path,
    process::{Command, Output},
};

fn link(t: &P, inputs: &[&Path], extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "--no-fork",
            "/machine:x64",
            "/entry:entry",
            "/subsystem:console",
            "/nodefaultlib",
            "--enable-auto-import",
        ])
        .arg(format!("/out:{}", t.path("auto.exe").display()))
        .args(extra)
        .args(inputs)
        .env_remove("BALD_CACHE")
        .output()
        .unwrap()
}
fn success(output: Output) {
    assert!(output.status.success(), "{output:?}");
}
fn u64le(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes[..8].try_into().unwrap())
}
fn u32le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().unwrap())
}
fn table(exe: &Path) -> (u64, Vec<[u32; 3]>) {
    let base =
        u64::from_str_radix(header_field(exe, "ImageBase").trim_start_matches("0x"), 16).unwrap();
    let (_, data) = pe_section(exe, b".data");
    let start = u64le(&data) - base;
    let end = u64le(&data[8..]) - base;
    let bytes = read_at_rva(exe, start, (end - start) as usize);
    assert_eq!(&bytes[..12], &[0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]);
    (
        base,
        bytes[12..]
            .chunks_exact(12)
            .map(|b| [u32le(b), u32le(&b[4..]), u32le(&b[8..])])
            .collect(),
    )
}

#[test]
fn auto_import_table_preserves_addends_and_relative_bias() {
    if !tools() {
        return;
    }
    let t = P::new();
    let Some(lib) = t.import_lib("provider", &["values DATA"]) else {
        return;
    };
    let obj = t.cc(
        "auto.s",
        r#"
        .text
        .globl entry, _pei386_runtime_relocator
    entry:
    _pei386_runtime_relocator:
        ret
        .data
        .quad __RUNTIME_PSEUDO_RELOC_LIST__
        .quad __RUNTIME_PSEUDO_RELOC_LIST_END__
        .quad values+12
        .long values-.-4
        .long 0
        .quad __imp_values
    "#,
    );
    success(link(&t, &[&obj, &lib], &[]));
    let exe = t.path("auto.exe");
    let (base, entries) = table(&exe);
    assert_eq!(entries.len(), 2);
    let (data_rva, data) = pe_section(&exe, b".data");
    let slot = u64le(&data[32..]) - base;
    assert_eq!(
        entries,
        vec![
            [slot as u32, data_rva as u32 + 16, 64],
            [slot as u32, data_rva as u32 + 24, 32],
        ]
    );
    // Independently apply the MinGW runtime's adjustment using a mock DLL address.
    let imported = base + 0x100000;
    let correction = imported - (base + slot);
    assert_eq!(u64le(&data[16..]) + correction, imported + 12);
    assert_eq!(
        i64::from(u32le(&data[24..]) as i32) + correction as i64,
        imported as i64 - (base + data_rva + 28) as i64
    );
    if Command::new("lld-link").arg("--version").output().is_ok() {
        let reference = t.path("reference.exe");
        success(
            Command::new("lld-link")
                .args([
                    "/lldmingw",
                    "/entry:entry",
                    "/nodefaultlib",
                    "/subsystem:console",
                    "/opt:noref",
                ])
                .arg(format!("/out:{}", reference.display()))
                .args([&obj, &lib])
                .output()
                .unwrap(),
        );
        let (_, expected) = table(&reference);
        assert_eq!(
            entries.iter().map(|e| e[2]).collect::<Vec<_>>(),
            expected.iter().map(|e| e[2]).collect::<Vec<_>>()
        );
        let (rva, _) = pe_section(&reference, b".data");
        assert_eq!(
            expected
                .iter()
                .map(|e| u64::from(e[1]) - rva)
                .collect::<Vec<_>>(),
            vec![16, 24]
        );
    }
    let disabled = link(&t, &[&obj, &lib], &["--disable-runtime-pseudo-reloc"]);
    assert!(!disabled.status.success());
    assert!(
        String::from_utf8_lossy(&disabled.stderr).contains("requires runtime pseudo-relocations")
    );
    success(link(
        &t,
        &[&obj, &lib],
        &[
            "--disable-runtime-pseudo-reloc",
            "--enable-runtime-pseudo-reloc",
        ],
    ));
    let disabled = link(&t, &[&obj, &lib], &["--disable-auto-import"]);
    assert!(!disabled.status.success());
}

#[test]
fn auto_import_requires_runtime_only_for_live_fixups() {
    if !tools() {
        return;
    }
    let t = P::new();
    let Some(lib) = t.import_lib("provider", &["values DATA"]) else {
        return;
    };
    let obj = t.cc(
        "missing.s",
        r#"
        .text
        .globl entry
    entry:
        ret
        .data
        .quad values
    "#,
    );
    let missing = link(&t, &[&obj, &lib], &[]);
    assert!(!missing.status.success());
    assert!(
        String::from_utf8_lossy(&missing.stderr).contains("_pei386_runtime_relocator"),
        "{missing:?}"
    );
    let dead = t.cc(
        "dead.s",
        r#"
        .text
        .globl entry
    entry:
        ret
        .section .data$dead,"dw",discard,dead
        .globl dead
    dead:
        .quad values
    "#,
    );
    success(link(
        &t,
        &[&dead, &lib],
        &["/opt:ref", "--disable-runtime-pseudo-reloc"],
    ));
    // A real definition wins even when the import library appears first.
    let native = t.cc("native.c", "int values = 42;");
    success(link(
        &t,
        &[&lib, &obj, &native],
        &["--disable-runtime-pseudo-reloc"],
    ));
}

#[test]
fn mingw_compiler_refptr_and_folded_sites_are_fixed_once() {
    if !tools() {
        return;
    }
    let t = P::new();
    let Some(lib) = t.import_lib("provider", &["values DATA"]) else {
        return;
    };
    let a = t.cc_flags(
        "x86_64-w64-windows-gnu",
        "a.c",
        "extern int values; int a(void) { return values; }",
        &[],
    );
    let b = t.cc_flags(
        "x86_64-w64-windows-gnu",
        "b.c",
        "extern int values; int b(void) { return values; }",
        &[],
    );
    let root = t.cc(
        "root.c",
        r#"
        extern int a(void), b(void);
        extern char __RUNTIME_PSEUDO_RELOC_LIST__[], __RUNTIME_PSEUDO_RELOC_LIST_END__[];
        void *bounds[] = {__RUNTIME_PSEUDO_RELOC_LIST__, __RUNTIME_PSEUDO_RELOC_LIST_END__};
        void _pei386_runtime_relocator(void) {}
        int entry(void) { _pei386_runtime_relocator(); return a() + b(); }
    "#,
    );
    success(link(
        &t,
        &[&root, &a, &b, &lib],
        &[
            "/opt:icf",
            "/include:_pei386_runtime_relocator",
            "/include:bounds",
        ],
    ));
    let (_, entries) = table(&t.path("auto.exe"));
    assert_eq!(
        entries.len(),
        1,
        "shared .refptr must only be adjusted once"
    );
    assert_eq!(entries[0][2], 64);
}

#[test]
fn lazy_iat_provider_and_alias_chain_receive_runtime_fixups() {
    if !tools() {
        return;
    }
    let t = P::new();
    let provider = t.cc(
        "iat.s",
        r#"
        .data
        .globl __imp_values
    __imp_values:
        .quad 0
    "#,
    );
    let archive = t.path("iat.a");
    success(
        Command::new("llvm-ar")
            .arg("crs")
            .arg(&archive)
            .arg(&provider)
            .output()
            .unwrap(),
    );
    let root = t.cc(
        "alias.s",
        r#"
        .text
        .globl entry, _pei386_runtime_relocator
    entry:
    _pei386_runtime_relocator:
        ret
        .data
        .quad __RUNTIME_PSEUDO_RELOC_LIST__
        .quad __RUNTIME_PSEUDO_RELOC_LIST_END__
        .quad alias+8
    "#,
    );
    success(link(
        &t,
        &[&root, &archive],
        &[
            "/alternatename:alias=middle",
            "/alternatename:middle=values",
            "/opt:ref",
        ],
    ));
    let exe = t.path("auto.exe");
    let (base, entries) = table(&exe);
    assert_eq!(entries.len(), 1);
    let (data_rva, data) = pe_section(&exe, b".data");
    assert_eq!(
        entries[0],
        [
            (u64le(&data[16..]) - base - 8) as u32,
            data_rva as u32 + 16,
            64
        ]
    );
}

#[test]
fn auto_imported_data_runs_after_v2_runtime_fixup() {
    if !tools() {
        return;
    }
    let t = P::new();
    let Some(lib) = t.import_lib("provider", &["values DATA"]) else {
        return;
    };
    let dll = t.cc(
        "provider.c",
        "__declspec(dllexport) int values[2] = {7, 42};",
    );
    success(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "/machine:x64", "/dll", "/nodefaultlib"])
            .arg(format!("/out:{}", t.path("provider.dll").display()))
            .arg(&dll)
            .output()
            .unwrap(),
    );
    // A minimal ABI-compatible runtime for writable ADDR64 fields. Production
    // MinGW CRTs call their own implementation, which also handles protection.
    let root = t.cc(
        "runtime.c",
        r#"
        typedef unsigned long long uintptr;
        extern char __ImageBase;
        extern unsigned __RUNTIME_PSEUDO_RELOC_LIST__[], __RUNTIME_PSEUDO_RELOC_LIST_END__[];
        extern int values[];
        int *volatile pointer = values + 1;
        __declspec(noinline) void _pei386_runtime_relocator(void) {
            char *base = &__ImageBase;
            unsigned *p = __RUNTIME_PSEUDO_RELOC_LIST__;
            if (p[0] || p[1] || p[2] != 1) return;
            for (p += 3; p < __RUNTIME_PSEUDO_RELOC_LIST_END__; p += 3) {
                if (p[2] != 64) return;
                uintptr *site = (uintptr *)(base + p[1]);
                *site += *(uintptr *)(base + p[0]) - (uintptr)(base + p[0]);
            }
        }
        int entry(void) { _pei386_runtime_relocator(); return *pointer; }
    "#,
    );
    success(link(&t, &[&root, &lib], &["/incremental", "--stats"]));
    let cached = link(&t, &[&root, &lib], &["/incremental", "--stats"]);
    assert!(cached.status.success(), "{cached:?}");
    assert!(
        String::from_utf8_lossy(&cached.stderr).contains("null-link"),
        "{cached:?}"
    );
    if let Some(mut command) = pe_command(&t.path("auto.exe")) {
        assert_eq!(command.output().unwrap().status.code(), Some(42));
    }
    let source = std::fs::read_to_string(t.path("runtime.c"))
        .unwrap()
        .replace("values + 1", "values + 0");
    t.cc("runtime.c", &source);
    let changed = link(&t, &[&root, &lib], &["/incremental", "--stats"]);
    assert!(changed.status.success(), "{changed:?}");
    let log = String::from_utf8_lossy(&changed.stderr);
    assert!(
        !log.contains("null-link") && !log.contains("patch-link"),
        "{log}"
    );
    let rebuilt = std::fs::read(t.path("auto.exe")).unwrap();
    std::fs::remove_file(t.path("auto.exe.bald-cache")).unwrap();
    success(link(&t, &[&root, &lib], &["/incremental", "--stats"]));
    assert_eq!(std::fs::read(t.path("auto.exe")).unwrap(), rebuilt);
    if let Some(mut command) = pe_command(&t.path("auto.exe")) {
        assert_eq!(command.output().unwrap().status.code(), Some(7));
    }
}

#[test]
fn arm64_auto_import_supports_pointer_fields_and_rejects_split_instructions() {
    if !tools() {
        return;
    }
    let t = P::new();
    // An ordinary COFF definition also models a traditional import library IAT.
    let root = t.cc_arm64(
        "arm.s",
        r#"
        .text
        .globl entry, _pei386_runtime_relocator
    entry:
    _pei386_runtime_relocator:
        ret
        .data
        .quad __RUNTIME_PSEUDO_RELOC_LIST__
        .quad __RUNTIME_PSEUDO_RELOC_LIST_END__
        .quad values+12
        .globl __imp_values
    __imp_values:
        .quad 0
    "#,
    );
    success(link(&t, &[&root], &["/machine:arm64"]));
    let (_, entries) = table(&t.path("auto.exe"));
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0][2], 64);
    let split = t.cc_arm64(
        "split.s",
        r#"
        .text
        .globl use
    use:
        adrp x0, values
        add x0, x0, :lo12:values
        ret
    "#,
    );
    let rejected = link(&t, &[&root, &split], &["/machine:arm64"]);
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("unsupported runtime pseudo-relocation"),
        "{rejected:?}"
    );
}

#[test]
fn explicit_imports_need_no_runtime_and_image_relative_auto_imports_are_rejected() {
    if !tools() {
        return;
    }
    let t = P::new();
    let Some(lib) = t.import_lib("provider", &["values DATA", "function"]) else {
        return;
    };
    let direct = t.cc(
        "explicit.c",
        r#"
        __declspec(dllimport) extern int values;
        int function(void);
        int entry(void) { return values + function(); }
    "#,
    );
    success(link(
        &t,
        &[&direct, &lib],
        &["--disable-runtime-pseudo-reloc"],
    ));
    let bounds = t.cc(
        "bounds.s",
        r#"
        .data
        .quad __RUNTIME_PSEUDO_RELOC_LIST__
        .quad __RUNTIME_PSEUDO_RELOC_LIST_END__
    "#,
    );
    success(link(
        &t,
        &[&direct, &bounds, &lib],
        &["--disable-auto-import", "--disable-runtime-pseudo-reloc"],
    ));
    let (_, data) = pe_section(&t.path("auto.exe"), b".data");
    assert_eq!(
        u64le(&data),
        u64le(&data[8..]),
        "disabled auto-import still supplies empty CRT bounds"
    );
    let relative = t.cc(
        "relative.s",
        r#"
        .text
        .globl entry
    entry:
        ret
        .data
        .long values@IMGREL
    "#,
    );
    let rejected = link(&t, &[&relative, &lib], &[]);
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("unsupported runtime pseudo-relocation"),
        "{rejected:?}"
    );
}

#[test]
fn icf_does_not_adjust_the_same_instruction_twice() {
    if !tools() {
        return;
    }
    let t = P::new();
    let Some(lib) = t.import_lib("provider", &["values DATA"]) else {
        return;
    };
    let root = t.cc(
        "fold.s",
        r#"
        .text
        .globl entry, _pei386_runtime_relocator
    entry:
    _pei386_runtime_relocator:
        ret
        .data
        .quad __RUNTIME_PSEUDO_RELOC_LIST__
        .quad __RUNTIME_PSEUDO_RELOC_LIST_END__
        .quad a, b
        .section .text,"xr",discard,a
        .globl a
    a:
        movl values(%rip), %eax
        ret
        .section .text,"xr",discard,b
        .globl b
    b:
        movl values(%rip), %eax
        ret
    "#,
    );
    success(link(&t, &[&root, &lib], &["/opt:icf"]));
    let exe = t.path("auto.exe");
    let (_, entries) = table(&exe);
    let (_, data) = pe_section(&exe, b".data");
    assert_eq!(u64le(&data[16..]), u64le(&data[24..]));
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0][2], 32);
}
