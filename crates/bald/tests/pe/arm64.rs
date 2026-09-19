//! Windows ARM64 PE/COFF tests.

use bald_test_support_pe::pe::*;
use std::process::Command;

/// ARM64 (aarch64) PE: the same pipeline with the ARM64 relocations —
/// PAGEBASE_REL21 (adrp), PAGEOFFSET_12 (ldr/add), ADDR64 (+DIR64 base reloc),
/// ADDR32NB (.pdata). The machine is inferred from the object.
#[test]
fn arm64_object_links_to_valid_pe() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let o = t.cc_arm64(
        "ae.c",
        r#"
int global = 100;
static int helper(int x){ return x + global; }
int (*fp)(int) = helper;
int entry(void){ int r = helper(5); return fp(r) + global; }
"#,
    );
    let exe = t.link_bald("ae.exe", "entry", &[&o]);

    // ARM64 PE32+ with the exception directory and a valid function pointer.
    assert!(
        header_field(&exe, "Machine").contains("ARM64"),
        "not an ARM64 image"
    );
    assert_eq!(header_field(&exe, "Magic"), "0x20B");
    let image_base = 0x1_4000_0000u64;
    let text_rva = u64::from_str_radix(
        header_field(&exe, "BaseOfCode").trim_start_matches("0x"),
        16,
    )
    .unwrap();
    // fp (ADDR64) must resolve to ImageBase + a code RVA and carry a DIR64.
    let secs = Command::new("llvm-readobj")
        .args(["--sections"])
        .arg(&exe)
        .output()
        .unwrap();
    let secs = String::from_utf8_lossy(&secs.stdout);
    let (mut name, mut drva, mut dsz) = (String::new(), 0u64, 0u64);
    for l in secs.lines() {
        let tl = l.trim();
        if let Some(v) = tl.strip_prefix("Name:") {
            name = v.trim().split(' ').next().unwrap().to_string();
        } else if let Some(v) = tl.strip_prefix("VirtualAddress:") {
            if name == ".data" {
                drva = u64::from_str_radix(v.trim().trim_start_matches("0x"), 16).unwrap();
            }
        } else if let Some(v) = tl.strip_prefix("VirtualSize:")
            && name == ".data"
        {
            dsz = u64::from_str_radix(v.trim().trim_start_matches("0x"), 16).unwrap();
        }
    }
    let mut found = None;
    let mut off = 0;
    while off + 8 <= dsz {
        let v = u64::from_le_bytes(read_at_rva(&exe, drva + off, 8).try_into().unwrap());
        if v >= image_base && v < image_base + 0x100000 {
            found = Some(v);
            break;
        }
        off += 8;
    }
    let ptr = found.expect("no fn pointer in .data");
    let rva = ptr - image_base;
    assert!(
        rva >= text_rva && rva < drva,
        "ADDR64 fn pointer {ptr:#x} not in .text"
    );

    let br = Command::new("llvm-readobj")
        .args(["--coff-basereloc"])
        .arg(&exe)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&br.stdout).contains("DIR64"),
        "no DIR64 base reloc"
    );
}

/// COFF `$` suffixes order contributions inside their canonical output
/// section. This is how `.CRT$X*` initializers and `.tls$*` boundary fragments
/// establish runtime order; command-line concatenation gives the wrong image.
#[test]
fn grouped_section_contributions_are_lexically_ordered() {
    if !tools() || Command::new("lld-link").arg("--version").output().is_err() {
        eprintln!("skipping: tools or lld-link unavailable");
        return;
    }
    let t = P::new();
    let late = ".text\n.globl entry\nentry:\n ret\n\
                .section .rdata$ZZZ,\"dr\"\n.quad 0x5a5a5a5a5a5a5a5a\n\
                .section .rdata$MMM,\"dr\"\n.quad 0x1111111111111111\n";
    let early = ".section .rdata$AAA,\"dr\"\n.quad 0x4141414141414141\n\
                 .section .rdata$MMM,\"dr\"\n.quad 0x2222222222222222\n";
    let expected: Vec<u8> = [
        0x4141_4141_4141_4141u64,
        0x1111_1111_1111_1111,
        0x2222_2222_2222_2222,
        0x5a5a_5a5a_5a5a_5a5a,
    ]
    .into_iter()
    .flat_map(u64::to_le_bytes)
    .collect();

    for (tag, target, machine) in [
        ("amd64", "x86_64-pc-windows-msvc", "x64"),
        ("arm64", "aarch64-pc-windows-msvc", "arm64"),
    ] {
        // Pass ZZZ before AAA on purpose. The two MMM contributions verify
        // stable input order within one same-name block.
        let late = t.cc_target(target, &format!("group_late_{tag}.s"), late);
        let early = t.cc_target(target, &format!("group_early_{tag}.s"), early);
        let bald = t.link_bald(&format!("grouped_{tag}.exe"), "entry", &[&late, &early]);
        let lld = t.path(&format!("grouped_{tag}_lld.exe"));
        let output = Command::new("lld-link")
            .arg(format!("/machine:{machine}"))
            .args(["/entry:entry", "/subsystem:console", "/nodefaultlib"])
            .arg(format!("/out:{}", lld.display()))
            .arg(&late)
            .arg(&early)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "lld-link {tag}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let bald_data = pe_section_bytes(&bald, b".rdata");
        let lld_data = pe_section_bytes(&lld, b".rdata");
        assert_eq!(bald_data, lld_data, "{tag} grouped order differs from lld");
        assert_eq!(bald_data, expected, "{tag} grouped order is not lexical");
    }
}

/// SECTION and plain SECREL are not confined to CodeView. LLVM's `.secidx`
/// and `.secrel32` directives can place them in ordinary allocated data, where
/// leaving their fields untouched corrupts the consumer's section/offset pair.
#[test]
fn allocated_section_relative_relocations_match_lld() {
    if !tools() || Command::new("lld-link").arg("--version").output().is_err() {
        eprintln!("skipping: tools or lld-link unavailable");
        return;
    }
    let t = P::new();
    for (tag, target, machine) in [
        ("amd64", "x86_64-pc-windows-msvc", "x64"),
        ("arm64", "aarch64-pc-windows-msvc", "arm64"),
    ] {
        let object = t.cc_target(
            target,
            &format!("section_pair_{tag}.s"),
            ".text\n.globl entry\nentry:\n ret\n\
             .data\n.space 0x234\n.globl target\ntarget:\n.long 0\n\
             .globl reloc_values\nreloc_values:\n.secidx target\n.secrel32 target\n",
        );
        let bald = t.link_bald(&format!("section_pair_{tag}.exe"), "entry", &[&object]);
        let lld = t.path(&format!("section_pair_{tag}_lld.exe"));
        let output = Command::new("lld-link")
            .arg(format!("/machine:{machine}"))
            .args(["/entry:entry", "/subsystem:console", "/nodefaultlib"])
            .arg(format!("/out:{}", lld.display()))
            .arg(&object)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "lld-link {tag}: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let bald_data = pe_section_bytes(&bald, b".data");
        let lld_data = pe_section_bytes(&lld, b".data");
        assert_eq!(
            &bald_data[0x238..0x23e],
            &lld_data[0x238..0x23e],
            "{tag} SECTION/SECREL fields differ from lld"
        );
        assert_ne!(
            u16::from_le_bytes(bald_data[0x238..0x23a].try_into().unwrap()),
            0,
            "{tag} SECTION relocation was left unapplied"
        );
        assert_eq!(
            u32::from_le_bytes(bald_data[0x23a..0x23e].try_into().unwrap()),
            0x234,
            "{tag} SECREL relocation did not encode the target's section offset"
        );
    }
}

/// Clang uses section-relative offsets for native Windows TLS. AMD64 carries
/// the whole offset in SECREL; ARM64 splits it between ADD's high 12 bits and
/// LDR's scaled low 12 bits. Keep the target past 4 KiB with a nonzero low part
/// so neither half can accidentally pass while left as zero.
#[test]
fn clang_tls_section_relative_relocations_match_lld() {
    if !tools() || Command::new("lld-link").arg("--version").output().is_err() {
        eprintln!("skipping: tools or lld-link unavailable");
        return;
    }
    let t = P::new();
    let source = "extern __declspec(thread) int tls_value; unsigned _tls_index;\n\
                  void __dyn_tls_on_demand_init(void){}\n\
                  int entry(void){ return tls_value; }\n";
    let tls_data = ".section .tls$ZZZ,\"dw\"\n.globl __tls_guard\n__tls_guard:\n\
                    .byte 1\n.space 0x511f\n.globl tls_value\n.p2align 2\n\
                    tls_value:\n.long 42\n";

    for (tag, target, machine) in [
        ("amd64", "x86_64-pc-windows-msvc", "x64"),
        ("arm64", "aarch64-pc-windows-msvc", "arm64"),
    ] {
        let code = t.cc_target(target, &format!("tls_code_{tag}.c"), source);
        let data = t.cc_target(target, &format!("tls_data_{tag}.s"), tls_data);
        let bald = t.link_bald(&format!("tls_reloc_{tag}.exe"), "entry", &[&code, &data]);
        let lld = t.path(&format!("tls_reloc_{tag}_lld.exe"));
        let output = Command::new("lld-link")
            .arg(format!("/machine:{machine}"))
            .args(["/entry:entry", "/subsystem:console", "/nodefaultlib"])
            .arg(format!("/out:{}", lld.display()))
            .arg(&code)
            .arg(&data)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "lld-link {tag}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let bald_text = pe_section_bytes(&bald, b".text");
        let lld_text = pe_section_bytes(&lld, b".text");

        if tag == "amd64" {
            let at = coff_relocation_offset(&code, "IMAGE_REL_AMD64_SECREL", "tls_value");
            let bald_value = u32::from_le_bytes(bald_text[at..at + 4].try_into().unwrap());
            let lld_value = u32::from_le_bytes(lld_text[at..at + 4].try_into().unwrap());
            assert_eq!(bald_value, lld_value, "AMD64 TLS SECREL differs from lld");
            assert_eq!(bald_value, 0x5120, "AMD64 TLS SECREL was left unapplied");
        } else {
            let high = coff_relocation_offset(&code, "IMAGE_REL_ARM64_SECREL_HIGH12A", "tls_value");
            let low = coff_relocation_offset(&code, "IMAGE_REL_ARM64_SECREL_LOW12L", "tls_value");
            let bald_high = u32::from_le_bytes(bald_text[high..high + 4].try_into().unwrap());
            let lld_high = u32::from_le_bytes(lld_text[high..high + 4].try_into().unwrap());
            let bald_low = u32::from_le_bytes(bald_text[low..low + 4].try_into().unwrap());
            let lld_low = u32::from_le_bytes(lld_text[low..low + 4].try_into().unwrap());
            assert_eq!(
                bald_high, lld_high,
                "ARM64 high TLS SECREL differs from lld"
            );
            assert_eq!(bald_low, lld_low, "ARM64 low TLS SECREL differs from lld");
            assert_eq!((bald_high >> 10) & 0xfff, 5);
            assert_eq!((bald_low >> 10) & 0xfff, 0x120 >> 2);
        }
    }
}

/// ARM64 instruction relocations carry implicit addends in their immediate
/// fields. This case deliberately makes a 16-byte vector member cross a page:
/// ADRP must use its encoded +16 addend, while LDR Q must add its scaled +1 and
/// wrap the low page offset to zero. It also covers Q-register scale 4, whose
/// encoding differs from scalar load/store sizes.
#[test]
fn arm64_page_relocations_preserve_addends_and_vector_scale() {
    if !tools() || Command::new("lld-link").arg("--version").output().is_err() {
        eprintln!("skipping: tools or lld-link unavailable");
        return;
    }
    let t = P::new();
    let code = t.cc_arm64(
        "vector_page.c",
        "typedef unsigned char v16 __attribute__((vector_size(16)));\n\
         struct Holder { unsigned char pad[16]; v16 value; };\n\
         extern struct Holder block;\n\
         v16 entry(void){ return block.value; }\n",
    );
    let data = t.cc_target(
        "aarch64-pc-windows-msvc",
        "vector_page_data.s",
        ".data\n.space 0xff0\n.globl block\n.p2align 4\nblock:\n.space 16\n\
         .byte 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15\n",
    );
    let bald = t.link_bald("vector_page.exe", "entry", &[&code, &data]);
    let lld = t.path("vector_page_lld.exe");
    let output = Command::new("lld-link")
        .args([
            "/machine:arm64",
            "/entry:entry",
            "/subsystem:console",
            "/nodefaultlib",
        ])
        .arg(format!("/out:{}", lld.display()))
        .arg(&code)
        .arg(&data)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "lld-link: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let adrp = coff_relocation_offset(&code, "IMAGE_REL_ARM64_PAGEBASE_REL21", "block");
    let ldr = coff_relocation_offset(&code, "IMAGE_REL_ARM64_PAGEOFFSET_12L", "block");
    for (name, exe) in [("bald", &bald), ("lld", &lld)] {
        let (text_rva, text) = pe_section(exe, b".text");
        let (data_rva, _) = pe_section(exe, b".data");
        let adrp_word = u32::from_le_bytes(text[adrp..adrp + 4].try_into().unwrap());
        let encoded = (((adrp_word >> 29) & 0x3) | ((adrp_word >> 3) & 0x1f_fffc)) as i64;
        let page_delta = (encoded << 43) >> 43;
        let resolved_page = (((text_rva + adrp as u64) as i64 >> 12) + page_delta) << 12;
        assert_eq!(
            resolved_page as u64,
            data_rva + 0x1000,
            "{name} discarded ADRP's implicit +16 addend"
        );

        let ldr_word = u32::from_le_bytes(text[ldr..ldr + 4].try_into().unwrap());
        assert_eq!(
            (ldr_word >> 10) & 0xfff,
            0,
            "{name} did not scale and page-wrap the LDR Q offset"
        );
    }
}

/// AArch64's three immediate branch encodings reach +/-128 MiB, +/-1 MiB,
/// and +/-32 KiB respectively. A linker must synthesize a nearby veneer when
/// a target lies farther away; masking the displacement wraps to unrelated
/// code. Large uninitialized sections make each case real without creating
/// large fixture or output files.
#[test]
fn arm64_out_of_range_branches_use_veneers() {
    if !tools() || Command::new("lld-link").arg("--version").output().is_err() {
        eprintln!("skipping: tools or lld-link unavailable");
        return;
    }
    let t = P::new();
    let cases = [
        (
            "branch26",
            "b target",
            "IMAGE_REL_ARM64_BRANCH26",
            0x0800_0000u64,
        ),
        (
            "branch19",
            "b.eq target",
            "IMAGE_REL_ARM64_BRANCH19",
            0x0010_0000,
        ),
        (
            "branch14",
            "tbz w0, #0, target",
            "IMAGE_REL_ARM64_BRANCH14",
            0x0000_8000,
        ),
    ];
    for (name, instruction, relocation, padding) in cases {
        let object = t.cc_target(
            "aarch64-pc-windows-msvc",
            &format!("{name}.s"),
            &format!(
                ".text\n.globl entry\nentry:\n {instruction}\n\
                 .bss\n.space {padding:#x}\n.globl target\ntarget:\n.space 4\n"
            ),
        );
        assert_eq!(coff_relocation_offset(&object, relocation, "target"), 0);

        let bald = t.link_bald(&format!("{name}.exe"), "entry", &[&object]);
        let lld = t.path(&format!("{name}_lld.exe"));
        let output = Command::new("lld-link")
            .args([
                "/machine:arm64",
                "/entry:entry",
                "/subsystem:console",
                "/nodefaultlib",
            ])
            .arg(format!("/out:{}", lld.display()))
            .arg(&object)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "lld-link {name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        for (linker, exe, target_section) in
            [("bald", &bald, b".bss".as_slice()), ("lld", &lld, b".data")]
        {
            let (text_rva, text) = pe_section(exe, b".text");
            assert!(text.len() >= 16, "{linker} emitted no {name} veneer");
            let branch = u32::from_le_bytes(text[..4].try_into().unwrap());
            let encoded_words = match name {
                "branch26" => branch & 0x03ff_ffff,
                "branch19" => (branch >> 5) & 0x0007_ffff,
                _ => (branch >> 5) & 0x0000_3fff,
            };
            assert_eq!(
                encoded_words, 1,
                "{linker} {name} does not target its veneer"
            );
            let (target_rva, _) = pe_section(exe, target_section);
            assert_eq!(
                arm64_veneer_target(text_rva, &text, 4),
                target_rva + padding,
                "{linker} {name} veneer resolves to the wrong target"
            );
        }
    }
}

#[test]
fn arm64_far_call_executes_through_veneer() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc_target(
        "aarch64-pc-windows-msvc",
        "far_call.s",
        ".text\n.globl entry\nentry:\n stp x29, x30, [sp, #-16]!\n mov x29, sp\n\
         bl target\n ldp x29, x30, [sp], #16\n ret\n\
         .section .gap,\"bw\"\n.space 0x8000000\n\
         .section .late,\"xr\"\n.globl target\ntarget:\n mov w0, #42\n ret\n",
    );
    let exe = t.link_bald("far_call.exe", "entry", &[&object]);
    let Some(code) = run_arm64_pe_payload(&t, &exe, false) else {
        eprintln!("skipping: qemu-aarch64-static or cross-binutils unavailable");
        return;
    };
    assert_eq!(code, 42, "far BL did not execute through its veneer");
}

#[test]
fn arm64_branch_to_misaligned_symbol_is_rejected() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let code = t.cc_target(
        "aarch64-pc-windows-msvc",
        "misaligned_branch.s",
        ".text\n.globl entry\nentry:\n b target\n",
    );
    let target = t.cc_target(
        "aarch64-pc-windows-msvc",
        "misaligned_target.s",
        ".text\n.byte 0\n.globl target\ntarget:\n ret\n",
    );
    let output = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-e", "entry", "-o"])
        .arg(t.path("misaligned.exe"))
        .arg(&code)
        .arg(&target)
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "misaligned branch unexpectedly linked"
    );
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("BRANCH26") && error.contains("misaligned"),
        "wrong diagnostic: {error}"
    );
}

#[test]
fn arm64_pe_payload_executes_under_qemu() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let o = t.cc_arm64(
        "run.c",
        r#"
volatile int bias = 9;
__declspec(noinline) static int add_bias(int x) { return x + bias; }
int (*volatile dispatch)(int) = add_bias;
int entry(void) { return dispatch(33); }
"#,
    );
    let exe = t.link_bald("run.exe", "entry", &[&o]);
    let Some(code) = run_arm64_pe_payload(&t, &exe, false) else {
        eprintln!("skipping: qemu-aarch64-static or cross-binutils unavailable");
        return;
    };
    if code != 42 {
        let P { dir } = t;
        let kept = dir.keep();
        panic!(
            "ARM64 PE payload returned {code}, expected 42; retained carrier at {}",
            kept.display()
        );
    }
}

/// ARM64 imports: a `__declspec(dllimport)` call resolves through an IAT slot
/// (adrp/ldr) or a synthesized adrp/ldr/br thunk, and the import directory is
/// built the same way as x86-64.
#[test]
fn arm64_imports_from_a_dll() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let Some(lib) = t.import_lib("kernel32", &["ExitProcess"]) else {
        eprintln!("skipping: llvm-dlltool unavailable");
        return;
    };
    // Rebuild the import lib for arm64 (the shared helper targets x86-64).
    let def = t.path("k.def");
    std::fs::write(&def, "LIBRARY kernel32.dll\nEXPORTS\nExitProcess\n").unwrap();
    let alib = t.path("kernel32_arm64.lib");
    let out = Command::new("llvm-dlltool")
        .args(["-m", "arm64", "-d"])
        .arg(&def)
        .arg("-l")
        .arg(&alib)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "llvm-dlltool: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = lib;
    let o = t.cc_arm64(
        "ai.c",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\nvoid mainCRTStartup(void){ ExitProcess(42); }\n",
    );
    let exe = t.link_bald("ai.exe", "mainCRTStartup", &[&o, &alib]);
    let imp = Command::new("llvm-readobj")
        .args(["--coff-imports"])
        .arg(&exe)
        .output()
        .unwrap();
    let imp = String::from_utf8_lossy(&imp.stdout);
    assert!(
        imp.contains("kernel32.dll") && imp.contains("ExitProcess"),
        "import missing:\n{imp}"
    );
    // The code must reference the IAT via adrp/ldr and branch (br).
    let dis = Command::new("llvm-objdump")
        .args(["-d", "--section=.text"])
        .arg(&exe)
        .output()
        .unwrap();
    let dis = String::from_utf8_lossy(&dis.stdout);
    assert!(
        dis.contains("adrp") && dis.contains("ldr") && dis.contains("br"),
        "expected adrp/ldr/br to the IAT:\n{dis}"
    );
    let Some(code) = run_arm64_pe_payload(&t, &exe, true) else {
        eprintln!("skipping: qemu-aarch64-static or cross-binutils unavailable");
        return;
    };
    assert_eq!(
        code, 42,
        "ARM64 import thunk did not reach the resolved IAT target"
    );
}

/// Import libraries are archives, so normal first-definer ordering applies.
/// Making every short-import member globally visible causes the last library
/// to win when two DLLs export the same name.
#[test]
fn duplicate_import_name_uses_the_first_library() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let Some(first) = t.import_lib("first", &["same_name"]) else {
        eprintln!("skipping: llvm-dlltool unavailable");
        return;
    };
    let second = t.import_lib("second", &["same_name"]).unwrap();
    let object = t.cc(
        "ordered.c",
        "__declspec(dllimport) int same_name(void);\nint mainCRTStartup(void){return same_name();}\n",
    );
    let exe = t.link_bald("ordered.exe", "mainCRTStartup", &[&object, &first, &second]);
    let imports = Command::new("llvm-readobj")
        .arg("--coff-imports")
        .arg(&exe)
        .output()
        .unwrap();
    let imports = String::from_utf8_lossy(&imports.stdout);
    assert!(imports.contains("first.dll"), "{imports}");
    assert!(!imports.contains("second.dll"), "{imports}");

    if Command::new("lld-link").arg("--version").output().is_ok() {
        let reference = t.path("ordered-lld.exe");
        let output = Command::new("lld-link")
            .args([
                "/entry:mainCRTStartup",
                "/subsystem:console",
                "/nodefaultlib",
            ])
            .arg(format!("/out:{}", reference.display()))
            .args([&object, &first, &second])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "lld-link: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let reference_imports = Command::new("llvm-readobj")
            .arg("--coff-imports")
            .arg(reference)
            .output()
            .unwrap();
        let reference_imports = String::from_utf8_lossy(&reference_imports.stdout);
        assert!(
            reference_imports.contains("first.dll"),
            "{reference_imports}"
        );
        assert!(
            !reference_imports.contains("second.dll"),
            "{reference_imports}"
        );
    }
}

#[test]
fn ordinal_only_import_sets_the_pe32plus_ordinal_flag() {
    if !tools()
        || Command::new("llvm-dlltool")
            .arg("--version")
            .output()
            .is_err()
    {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let definition = t.path("ordinal.def");
    std::fs::write(
        &definition,
        "LIBRARY ordinal.dll\nEXPORTS\nOrdinalOnly @37 NONAME\n",
    )
    .unwrap();
    let library = t.path("ordinal.lib");
    let dlltool = Command::new("llvm-dlltool")
        .args(["-m", "i386:x86-64", "-d"])
        .arg(&definition)
        .arg("-l")
        .arg(&library)
        .output()
        .unwrap();
    assert!(
        dlltool.status.success(),
        "llvm-dlltool: {}",
        String::from_utf8_lossy(&dlltool.stderr)
    );
    let object = t.cc(
        "ordinal.c",
        "__declspec(dllimport) int OrdinalOnly(void);\nint mainCRTStartup(void){return OrdinalOnly();}\n",
    );
    let exe = t.link_bald("ordinal.exe", "mainCRTStartup", &[&object, &library]);

    let image = std::fs::read(&exe).unwrap();
    let pe = u32::from_le_bytes(image[0x3c..0x40].try_into().unwrap()) as usize;
    let optional = pe + 24;
    let import_rva =
        u32::from_le_bytes(image[optional + 120..optional + 124].try_into().unwrap()) as u64;
    assert_ne!(import_rva, 0, "missing import directory");
    let descriptor = read_at_rva(&exe, import_rva, 20);
    let lookup_rva = u32::from_le_bytes(descriptor[..4].try_into().unwrap()) as u64;
    let lookup = u64::from_le_bytes(read_at_rva(&exe, lookup_rva, 8).try_into().unwrap());
    assert_eq!(
        lookup,
        (1u64 << 63) | 37,
        "wrong ordinal import lookup entry"
    );
}

/// A PE image has one machine type. Accepting both AMD64 and ARM64 objects in
/// one link used the first object's header while relocating each contribution
/// according to its own architecture, producing a hybrid image no loader can
/// execute.
#[test]
fn mixed_coff_machines_are_rejected() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let amd64 = t.cc("x64.c", "int entry(void){return 1;}\n");
    let arm64 = t.cc_arm64("arm64.c", "int other(void){return 2;}\n");
    let output = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-e", "entry", "-o"])
        .arg(t.path("mixed.exe"))
        .args([&amd64, &arm64])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "mixed-machine link unexpectedly succeeded"
    );
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("does not match output machine"),
        "unexpected diagnostic: {error}"
    );
}

#[test]
fn delayed_imports_preserve_arm64_integer_vector_and_indirect_result_arguments() {
    if !tools() {
        return;
    }
    let t = P::new();
    let provider = t.cc_arm64(
        "delay-provider.c",
        "int sum(void){return 0;} int mixed(void){return 0;} int aggregate(void){return 0;}",
    );
    let library = t.path("delay-provider.lib");
    let output = Command::new(bald_test_support_base::bald_executable())
        .args([
            "--no-fork",
            "/DLL",
            "/EXPORT:sum",
            "/EXPORT:mixed,@7,NONAME",
            "/EXPORT:aggregate",
        ])
        .arg(format!("/OUT:{}", t.path("delay-provider.dll").display()))
        .arg(format!("/IMPLIB:{}", library.display()))
        .arg(provider)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let object = t.cc_arm64("delay-entry.c", r#"
int _fltused=0;
struct Big { long long a,b,c; };
__declspec(dllimport) long long sum(long long,long long,long long,long long,long long,long long,long long,long long,long long);
__declspec(dllimport) double mixed(double,double,double,double,double,double,double,double);
__declspec(dllimport) struct Big aggregate(long long);
long long sum_impl(long long a,long long b,long long c,long long d,long long e,long long f,long long g,long long h,long long i){return a+b+c+d+e+f+g+h+i;}
double mixed_impl(double a,double b,double c,double d,double e,double f,double g,double h){return a+b+c+d+e+f+g+h;}
struct Big aggregate_impl(long long v){struct Big result={v,v+1,v+2};return result;}
volatile int calls=0;
void *__delayLoadHelper2(unsigned *desc, void **slot) {
    void *target;
    if (desc[0]!=1) return 0;
    if (*slot==(void*)sum_impl || *slot==(void*)mixed_impl || *slot==(void*)aggregate_impl) return *slot;
    switch(calls++) { case 0:target=(void*)sum_impl;break;case 1:target=(void*)mixed_impl;break;default:target=(void*)aggregate_impl;break; }
    *slot=target;
    __asm__ volatile (
        "mov x1,xzr;mov x2,xzr;mov x3,xzr;mov x4,xzr;mov x5,xzr;mov x6,xzr;mov x7,xzr;mov x8,xzr;"
        "movi v0.16b,#0;movi v1.16b,#0;movi v2.16b,#0;movi v3.16b,#0;movi v4.16b,#0;movi v5.16b,#0;movi v6.16b,#0;movi v7.16b,#0"
        : : : "x1","x2","x3","x4","x5","x6","x7","x8","v0","v1","v2","v3","v4","v5","v6","v7");
    return target;
}
int entry(void){
    if(sum(1,2,3,4,5,6,7,8,6)!=42)return 1;
    if(mixed(1,2,3,4,5,6,7,14)!=42)return 2;
    struct Big result=aggregate(40);
    if(result.a!=40||result.b!=41||result.c!=42)return 3;
    if(sum(1,2,3,4,5,6,7,8,6)!=42||calls!=3)return 4;
    return 42;
}
"#);
    let image = t.path("arm-delay.exe");
    let output = Command::new(bald_test_support_base::bald_executable())
        .args([
            "--no-fork",
            "/ENTRY:entry",
            "--section-alignment=16384",
            "/DELAYLOAD:delay-provider.dll",
            "/OPT:REF,ICF",
        ])
        .arg(format!("/OUT:{}", image.display()))
        .args([&object, &library])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let dump = Command::new("llvm-readobj")
        .args(["--coff-imports", "--unwind", "--coff-basereloc"])
        .arg(&image)
        .output()
        .unwrap();
    assert!(dump.status.success(), "{dump:?}");
    let dump = String::from_utf8_lossy(&dump.stdout);
    for expected in [
        "DelayImport {",
        "delay-provider.dll",
        "FunctionLength: 120",
        "str x30, [sp, #72]",
        "sub sp, #208",
        "DIR64",
    ] {
        assert!(dump.contains(expected), "missing {expected}: {dump}");
    }
    assert_eq!(pe_data_directory(&image, 13).1, 64);
    assert_eq!(pe_data_directory(&image, 1), (0, 0));
    if cfg!(all(windows, target_arch = "aarch64")) {
        assert_eq!(Command::new(&image).status().unwrap().code(), Some(42));
    } else if let Some(code) = run_arm64_pe_payload_on_macos(&t, &image)
        .or_else(|| run_arm64_pe_payload(&t, &image, false))
    {
        assert_eq!(code, 42);
    }
}
