use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{
    P, arm64_veneer_target, bald, bald_msvc, coff_relocation_offset, first_pointer_in, has, header_field, hex,
    lld_link, pe_data_directory, pe_section, pe_section_bytes, read_at_rva, readobj, run, run_arm64_pe_payload,
    run_arm64_pe_payload_on_macos, run_err, tools,
};
use std::path::{Path, PathBuf};
use std::process::Command;

/// An lld-link reference image for `/machine:<machine>` with entry `entry`.
fn link_lld_machine(t: &P, out: &str, machine: &str, inputs: &[&Path]) -> PathBuf {
    let exe = t.path(out);
    run(lld_link("entry", &exe).arg(format!("/machine:{machine}")).args(inputs));
    exe
}

/// Compare like personalities: GNU PE also emits constructor/destructor
/// boundary contributions, which change section indices and .rdata bytes.
fn link_bald_machine(t: &P, out: &str, machine: &str, inputs: &[&Path]) -> PathBuf {
    let exe = t.path(out);
    run(bald_msvc("entry", &exe).arg(format!("/machine:{machine}")).args(inputs));
    exe
}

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
        r"
int global = 100;
static int helper(int x){ return x + global; }
int (*fp)(int) = helper;
int entry(void){ int r = helper(5); return fp(r) + global; }
",
    );
    let exe = t.link_bald("ae.exe", "entry", &[&o]);

    // ARM64 PE32+ with the exception directory and a valid function pointer.
    assert!(header_field(&exe, "Machine").contains("ARM64"), "not an ARM64 image");
    assert_eq!(header_field(&exe, "Magic"), "0x20B");
    let image_base = 0x1_4000_0000u64;
    let text_rva = hex(&header_field(&exe, "BaseOfCode"));
    // fp (ADDR64) must resolve to ImageBase + a code RVA and carry a DIR64.
    let (data_rva, ptr) = first_pointer_in(&exe, b".data", image_base..image_base + 0x100000);
    let rva = ptr - image_base;
    assert!(rva >= text_rva && rva < data_rva, "ADDR64 fn pointer {ptr:#x} not in .text");
    assert!(readobj(&["--coff-basereloc"], &exe).contains("DIR64"), "no DIR64 base reloc");
}

/// COFF `$` suffixes order contributions inside their canonical output
/// section. This is how `.CRT$X*` initializers and `.tls$*` boundary fragments
/// establish runtime order; command-line concatenation gives the wrong image.
#[test]
fn grouped_section_contributions_are_lexically_ordered() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let late = ".text\n.globl entry\nentry:\n ret\n\
                .section .rdata$ZZZ,\"dr\"\n.quad 0x5a5a5a5a5a5a5a5a\n\
                .section .rdata$MMM,\"dr\"\n.quad 0x1111111111111111\n";
    let early = ".section .rdata$AAA,\"dr\"\n.quad 0x4141414141414141\n\
                 .section .rdata$MMM,\"dr\"\n.quad 0x2222222222222222\n";
    let expected: Vec<u8> =
        [0x4141_4141_4141_4141u64, 0x1111_1111_1111_1111, 0x2222_2222_2222_2222, 0x5a5a_5a5a_5a5a_5a5a]
            .into_iter()
            .flat_map(u64::to_le_bytes)
            .collect();

    for (tag, target, machine) in
        [("amd64", "x86_64-pc-windows-msvc", "x64"), ("arm64", "aarch64-pc-windows-msvc", "arm64")]
    {
        // Pass ZZZ before AAA on purpose. The two MMM contributions verify
        // stable input order within one same-name block.
        let late = t.cc_target(target, &format!("group_late_{tag}.s"), late);
        let early = t.cc_target(target, &format!("group_early_{tag}.s"), early);
        let bald = link_bald_machine(&t, &format!("grouped_{tag}.exe"), machine, &[&late, &early]);
        let lld = link_lld_machine(&t, &format!("grouped_{tag}_lld.exe"), machine, &[&late, &early]);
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
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    for (tag, target, machine) in
        [("amd64", "x86_64-pc-windows-msvc", "x64"), ("arm64", "aarch64-pc-windows-msvc", "arm64")]
    {
        let object = t.cc_target(
            target,
            &format!("section_pair_{tag}.s"),
            ".text\n.globl entry\nentry:\n ret\n\
             .data\n.space 0x234\n.globl target\ntarget:\n.long 0\n\
             .globl reloc_values\nreloc_values:\n.secidx target\n.secrel32 target\n",
        );
        let bald = link_bald_machine(&t, &format!("section_pair_{tag}.exe"), machine, &[&object]);
        let lld = link_lld_machine(&t, &format!("section_pair_{tag}_lld.exe"), machine, &[&object]);

        let bald_data = pe_section_bytes(&bald, b".data");
        let lld_data = pe_section_bytes(&lld, b".data");
        assert_eq!(&bald_data[0x238..0x23e], &lld_data[0x238..0x23e], "{tag} SECTION/SECREL fields differ from lld");
        assert_ne!(
            u16::from_le_bytes(bald_data[0x238..0x23a].try_into().unwrap()),
            0,
            "{tag} SECTION relocation was left unapplied"
        );
        assert_eq!(
            Le::get_at::<u32>(&bald_data, 0x23a),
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
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let source = "extern __declspec(thread) int tls_value; unsigned _tls_index;\n\
                  void __dyn_tls_on_demand_init(void){}\n\
                  int entry(void){ return tls_value; }\n";
    let tls_data = ".section .tls$ZZZ,\"dw\"\n.globl __tls_guard\n__tls_guard:\n\
                    .byte 1\n.space 0x511f\n.globl tls_value\n.p2align 2\n\
                    tls_value:\n.long 42\n";

    for (tag, target, machine) in
        [("amd64", "x86_64-pc-windows-msvc", "x64"), ("arm64", "aarch64-pc-windows-msvc", "arm64")]
    {
        let code = t.cc_target(target, &format!("tls_code_{tag}.c"), source);
        let data = t.cc_target(target, &format!("tls_data_{tag}.s"), tls_data);
        let bald = t.link_bald(&format!("tls_reloc_{tag}.exe"), "entry", &[&code, &data]);
        let lld = link_lld_machine(&t, &format!("tls_reloc_{tag}_lld.exe"), machine, &[&code, &data]);
        let bald_text = pe_section_bytes(&bald, b".text");
        let lld_text = pe_section_bytes(&lld, b".text");

        if tag == "amd64" {
            let at = coff_relocation_offset(&code, "IMAGE_REL_AMD64_SECREL", "tls_value");
            let bald_value = Le::get_at::<u32>(&bald_text, at);
            let lld_value = Le::get_at::<u32>(&lld_text, at);
            assert_eq!(bald_value, lld_value, "AMD64 TLS SECREL differs from lld");
            assert_eq!(bald_value, 0x5120, "AMD64 TLS SECREL was left unapplied");
        } else {
            let high = coff_relocation_offset(&code, "IMAGE_REL_ARM64_SECREL_HIGH12A", "tls_value");
            let low = coff_relocation_offset(&code, "IMAGE_REL_ARM64_SECREL_LOW12L", "tls_value");
            let bald_high = Le::get_at::<u32>(&bald_text, high);
            let lld_high = Le::get_at::<u32>(&lld_text, high);
            let bald_low = Le::get_at::<u32>(&bald_text, low);
            let lld_low = Le::get_at::<u32>(&lld_text, low);
            assert_eq!(bald_high, lld_high, "ARM64 high TLS SECREL differs from lld");
            assert_eq!(bald_low, lld_low, "ARM64 low TLS SECREL differs from lld");
            assert_eq!((bald_high >> 10) & 0xfff, 5);
            assert_eq!((bald_low >> 10) & 0xfff, 0x120 >> 2);
        }
    }
}

/// The high SECREL immediate is a byte addend, as LLVM's assembler writes it:
/// lld-link adds it to the section offset before taking the high 12 bits.
/// Verify both the encoded instruction and its executed result.
#[test]
fn arm64_high_section_relative_addends_are_byte_offsets() {
    if !tools() {
        return;
    }
    let t = P::new();
    for (offset, addend) in [(0x5120, 1), (0x5fff, 2), (0x6000, 3), (0x2ff8, 0x10), (0x2000, 0xff0)] {
        let expected = (offset + addend) >> 12;
        let object = t.cc_target(
            "aarch64-pc-windows-msvc",
            &format!("high_{offset:x}_{addend}.s"),
            &format!(
                ".text\n.globl entry\nentry:\n mov x0,#0\n\
                 add x0,x0,:secrel_hi12:target+{addend}\n\
                 lsr x0,x0,#12\n ret\n\
                 .section .tls,\"dw\"\n.space {offset}\n\
                 .globl target\ntarget:\n.long 42\n"
            ),
        );
        let at = coff_relocation_offset(&object, "IMAGE_REL_ARM64_SECREL_HIGH12A", "target");
        let bald = t.link_bald("high.exe", "entry", &[&object]);
        let lld = link_lld_machine(&t, "high_lld.exe", "arm64", &[&object]);
        for image in [&bald, &lld] {
            let word = Le::get_at::<u32>(&pe_section_bytes(image, b".text"), at);
            assert_eq!((word >> 10) & 0xfff, expected, "{}", image.display());
            if let Some(status) = run_arm64_pe_payload(&t, image, false) {
                assert_eq!(status, expected as i32, "{}", image.display());
            }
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
    if !tools() {
        eprintln!("skipping: tools unavailable");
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
    let lld = link_lld_machine(&t, "vector_page_lld.exe", "arm64", &[&code, &data]);

    let adrp = coff_relocation_offset(&code, "IMAGE_REL_ARM64_PAGEBASE_REL21", "block");
    let ldr = coff_relocation_offset(&code, "IMAGE_REL_ARM64_PAGEOFFSET_12L", "block");
    for (name, exe) in [("bald", &bald), ("lld", &lld)] {
        let (text_rva, text) = pe_section(exe, b".text");
        let (data_rva, _) = pe_section(exe, b".data");
        let adrp_word = Le::get_at::<u32>(&text, adrp);
        let encoded = (((adrp_word >> 29) & 0x3) | ((adrp_word >> 3) & 0x1f_fffc)) as i64;
        let page_delta = (encoded << 43) >> 43;
        let resolved_page = (((text_rva + adrp as u64) as i64 >> 12) + page_delta) << 12;
        assert_eq!(resolved_page as u64, data_rva + 0x1000, "{name} discarded ADRP's implicit +16 addend");

        let ldr_word = Le::get_at::<u32>(&text, ldr);
        assert_eq!((ldr_word >> 10) & 0xfff, 0, "{name} did not scale and page-wrap the LDR Q offset");
    }
}

/// Encoded branch offsets select different bodies, in direct branches and
/// range-extension veneers. Negative offsets and TBZ's bit-number field must
/// not be mistaken for a zero addend or included in the addend respectively.
#[test]
fn arm64_branch_addends_reach_adjusted_bodies() {
    if !tools() {
        return;
    }
    let t = P::new();
    for (kind, instruction, bits) in [("jump", "b", 28), ("cond", "b.eq", 21), ("test", "tbz w0,#3,", 16)] {
        for (far, padding) in [(false, 0), (true, 1u32 << (bits - 1))] {
            if far && bits == 28 {
                continue;
            }
            for addend in [-8i32, 8, 8192] {
                let code = t.cc_target(
                    "aarch64-pc-windows-msvc", "branch_addend.s",
                    &format!(".text\n.globl entry\nentry:\n mov w0,#0\n cmp w0,#0\n {instruction} target\n mov w0,#99\n ret\n"),
                );
                // LLVM's assembler rejects nonzero BRANCH26 expressions.
                // Encode the implicit addend in its valid COFF instruction.
                let mut bytes = std::fs::read(&code).unwrap();
                let object = bald_coff::CoffObject::parse("branch", &bytes).unwrap();
                let field = object.sections[0].pointer_to_raw_data as usize + 8;
                let original = Le::get_at::<u32>(&bytes, field);
                let lsb = if bits == 28 { 0 } else { 5 };
                let patched = bald_aarch64_encoding::patch_field(original, lsb, bits - 2, (addend / 4) as u32);
                bytes[field..field + 4].copy_from_slice(&patched.to_le_bytes());
                std::fs::write(&code, bytes).unwrap();
                let target = t.cc_target(
                    "aarch64-pc-windows-msvc", "branch_target.s",
                    &format!(".text\n.space {padding}\n mov w0,#42\n ret\n.globl target\ntarget:\n mov w0,#11\n ret\n.space {}\n mov w0,#42\n ret\n", (addend - 8).max(0)),
                );
                let image = t.link_bald("adjusted.exe", "entry", &[&code, &target]);
                if let Some(status) = run_arm64_pe_payload(&t, &image, false) {
                    assert_eq!(status, 42, "{kind}, far={far}, addend={addend}");
                }
                // LLVM 18 ORs branch immediates instead of adding them.
                // This direct positive case has disjoint fields, so it is
                // also a valid independent linker control.
                if !far && addend == 8 {
                    let reference = link_lld_machine(&t, "adjusted_lld.exe", "arm64", &[&code, &target]);
                    if let Some(status) = run_arm64_pe_payload(&t, &reference, false) {
                        assert_eq!(status, 42, "LLVM {kind}");
                    }
                }
            }
        }
    }
}

#[test]
fn arm64_shared_veneers_keep_each_adjusted_target() {
    if !tools() {
        return;
    }
    let t = P::new();
    let code = t.cc_target(
        "aarch64-pc-windows-msvc",
        "shared_addends.s",
        r#"
.text
.globl entry
entry:
 stp x19,x30,[sp,#-16]!
 bl positive
 mov w19,w0
 bl same_target
 add w19,w19,w0
 bl negative
 add w0,w19,w0
 ldp x19,x30,[sp],#16
 ret
positive:
 mov w0,#0
 cmp w0,#0
 b.eq target+8
same_target:
 mov w0,#0
 tbz w0,#3,target+8
negative:
 mov w0,#0
 tbz w0,#6,target-8
"#,
    );
    let target = t.cc_target(
        "aarch64-pc-windows-msvc",
        "shared_target.s",
        r#"
.text
.space 0x100000
 mov w0,#43
 ret
.globl target
target:
 mov w0,#11
 ret
 mov w0,#42
 ret
"#,
    );
    let image = t.link_bald("shared_addends.exe", "entry", &[&code, &target]);
    if let Some(status) = run_arm64_pe_payload(&t, &image, false) {
        assert_eq!(status, 127);
    }
}

/// AArch64's three immediate branch encodings reach +/-128 MiB, +/-1 MiB,
/// and +/-32 KiB respectively. A linker must synthesize a nearby veneer when
/// a target lies farther away; masking the displacement wraps to unrelated
/// code. Large uninitialized sections make each case real without creating
/// large fixture or output files.
#[test]
fn arm64_out_of_range_branches_use_veneers() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let cases = [
        ("branch26", "b target", "IMAGE_REL_ARM64_BRANCH26", 0x0800_0000u64),
        ("branch19", "b.eq target", "IMAGE_REL_ARM64_BRANCH19", 0x0010_0000),
        ("branch14", "tbz w0, #0, target", "IMAGE_REL_ARM64_BRANCH14", 0x0000_8000),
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
        let lld = link_lld_machine(&t, &format!("{name}_lld.exe"), "arm64", &[&object]);

        for (linker, exe, target_section) in [("bald", &bald, b".bss".as_slice()), ("lld", &lld, b".data")] {
            let (text_rva, text) = pe_section(exe, b".text");
            assert!(text.len() >= 16, "{linker} emitted no {name} veneer");
            let branch = Le::get_at::<u32>(&text, 0);
            let encoded_words = match name {
                "branch26" => branch & 0x03ff_ffff,
                "branch19" => (branch >> 5) & 0x0007_ffff,
                _ => (branch >> 5) & 0x0000_3fff,
            };
            assert_eq!(encoded_words, 1, "{linker} {name} does not target its veneer");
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

/// Thunks sit in islands inside `.text`, after the contribution whose
/// branches need them, as lld-link's do: a CBZ (+/-1 MiB) and a TBZ (+/-32
/// KiB) across 1.5 MiB of code each reach their targets, where thunks at
/// the end of `.text` would be out of their range. Two branches to one
/// target share a thunk.
#[test]
fn arm64_range_thunks_sit_next_to_their_branches() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc_target(
        "aarch64-pc-windows-msvc",
        "islands.s",
        ".text\n.globl entry\nentry:\n mov x0, #0\n cbnz x0, far1\n cbz x0, far1\n\
         mov w0, #1\n ret\n\
         .section .text$z,\"xr\"\n.space 0x180000\n.globl far1\nfar1:\n mov w1, #0\n\
         tbz w1, #0, far2\n mov w0, #2\n ret\n\
         .section .text$zz,\"xr\"\n.space 0x180000\n.globl far2\nfar2:\n mov w0, #42\n ret\n",
    );
    let exe = t.link_bald("islands.exe", "entry", &[&object]);
    let (_, text) = pe_section(&exe, b".text");
    // entry's 20 bytes, then one shared thunk for far1.
    let thunks = (0..text.len() / 4).filter(|&word| Le::get_at::<u32>(&text, word * 4) == 0xd61f_0200).count();
    assert_eq!(thunks, 2, "one thunk per target per island");
    assert_eq!(Le::get_at::<u32>(&text, 28), 0xd61f_0200, "far1's thunk follows entry");
    let Some(code) = run_arm64_pe_payload(&t, &exe, false) else {
        eprintln!("skipping: qemu-aarch64-static or cross-binutils unavailable");
        return;
    };
    assert_eq!(code, 42, "the branches did not run through their islands");
}

#[test]
fn arm64_effective_targets_cross_both_branch_limits_after_edits() {
    if !tools() {
        return;
    }
    let t = P::new();
    for (bits, instruction) in [(16u32, "tbz w0,#3,"), (21, "b.eq")] {
        let limit = 1i64 << (bits - 1);
        for backwards in [false, true] {
            for addend in [-8i64, 8] {
                // An on-demand forward island itself moves the target. The
                // first out-of-range offsets can therefore be unattainable:
                // LLD 23 also oscillates around +limit while tuning padding.
                // Keep the exact encodable boundary, then choose an overflow
                // beyond the island/alignment gap. Backward limits stay exact.
                let goals = if backwards { [-limit, -limit - 4] } else { [limit - 4, limit + 64] };
                for goal in goals {
                    let mut padding = goal.unsigned_abs() as i64 - 64;
                    let image = t.path("boundary.exe");
                    let mut settled = false;
                    for _ in 0..6 {
                        let entry_section = if backwards { ".text$z" } else { ".text$a" };
                        let target_section = if backwards { ".text$a" } else { ".text$z" };
                        let pad_before = if backwards { 0 } else { padding };
                        let pad_after = if backwards { padding } else { 0 };
                        let obj = t.cc_target("aarch64-pc-windows-msvc", "boundary.s", &format!(
                            ".section {entry_section},\"xr\"\n.globl entry\nentry:\nmov w0,#0\ncmp w0,#0\n{instruction} target\nmov w0,#99\nret\n\
                             .section {target_section},\"xr\"\n.space {pad_before}\nmov w0,#42\nret\n.globl target\ntarget:mov w0,#11\nret\nmov w0,#42\nret\n.space {pad_after}\n"));
                        let mut bytes = std::fs::read(&obj).unwrap();
                        let coff = bald_coff::CoffObject::parse("boundary", &bytes).unwrap();
                        let index = (0..coff.sections.len())
                            .find(|&i| coff.section_name_at(i) == entry_section.as_bytes())
                            .unwrap();
                        let field = coff.sections[index].pointer_to_raw_data as usize + 8;
                        let original = Le::get_at::<u32>(&bytes, field);
                        drop(coff);
                        let patched = bald_aarch64_encoding::patch_field(original, 5, bits - 2, (addend / 4) as u32);
                        bytes[field..field + 4].copy_from_slice(&patched.to_le_bytes());
                        std::fs::write(&obj, bytes).unwrap();
                        run(bald("entry", &image).arg(&obj).env("BALD_CACHE", "0"));
                        let (text_rva, text) = pe_section(&image, b".text");
                        let entry = hex(&header_field(&image, "AddressOfEntryPoint"));
                        let site = entry + 8;
                        let marker =
                            (0..text.len()).step_by(4).find(|&at| Le::get_at::<u32>(&text, at) == 0x5280_0160).unwrap();
                        let effective = (text_rva + marker as u64).wrapping_add_signed(addend);
                        let actual = effective as i64 - site as i64;
                        if actual != goal {
                            padding += if backwards { actual - goal } else { goal - actual };
                            assert!(
                                padding >= 0,
                                "{bits} backwards={backwards} goal={goal} actual={actual} addend={addend}"
                            );
                            continue;
                        }
                        let word = Le::get_at::<u32>(&text, (site - text_rva) as usize);
                        let encoded = ((word >> 5) & ((1 << (bits - 2)) - 1)) as i64;
                        let displacement = (encoded << (66 - bits)) >> (64 - bits);
                        let destination = site.wrapping_add_signed(displacement);
                        if (-limit..limit).contains(&goal) {
                            assert_eq!(destination, effective);
                        } else {
                            assert_eq!(
                                arm64_veneer_target(text_rva, &text, (destination - text_rva) as usize),
                                effective
                            );
                        }
                        if let Some(status) = run_arm64_pe_payload(&t, &image, false) {
                            assert_eq!(status, 42);
                        }
                        let fresh = t.path("boundary-fresh.exe");
                        run(bald("entry", &fresh).arg(&obj).env("BALD_CACHE", "0"));
                        if let Some(status) = run_arm64_pe_payload(&t, &fresh, false) {
                            assert_eq!(status, 42);
                        }
                        let warm = t.path("boundary-warm.exe");
                        run(bald("entry", &warm).arg("--incremental").arg(&obj));
                        let mut edited = std::fs::read(&obj).unwrap();
                        // Change an unexecuted fallback instruction in the same input.
                        let fallback = edited.windows(4).position(|b| b == 0x5280_0c60u32.to_le_bytes()).unwrap();
                        edited[fallback..fallback + 4].copy_from_slice(&0x5280_0c40u32.to_le_bytes());
                        std::fs::write(&obj, edited).unwrap();
                        run(bald("entry", &warm).arg("--incremental").arg(&obj));
                        if let Some(status) = run_arm64_pe_payload(&t, &warm, false) {
                            assert_eq!(status, 42);
                        }
                        run(bald("entry", &fresh).arg(&obj).env("BALD_CACHE", "0"));
                        if let Some(status) = run_arm64_pe_payload(&t, &fresh, false) {
                            assert_eq!(status, 42);
                        }
                        settled = true;
                        break;
                    }
                    assert!(settled, "branch layout did not converge: {bits} {goal} {addend}");
                }
            }
        }
    }
}

/// /FORCE:UNRESOLVED leaves a missing symbol at absolute zero, out of any
/// branch's or ADRP's reach from an image at 0x140000000. Each branch goes
/// through a thunk that loads zero whole, and the ADRP becomes a MOVZ of
/// zero, so a call or load faults at null. (lld-link's ADRP thunks and
/// fields truncate the page delta and land at 0x200000000 instead.)
#[test]
fn arm64_force_unresolved_branches_and_pages_target_null() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc_target(
        "aarch64-pc-windows-msvc",
        "unresolved.s",
        ".text\n.globl entry\nentry:\n bl missing_call\n b.eq missing_cond\n\
         cbz x0, missing_cbz\n tbz x0, #3, missing_tbz\n adrp x1, missing_page\n\
         add x1, x1, :lo12:missing_page\n ldr x2, [x1, :lo12:missing_page]\n ret\n",
    );
    let exe = t.path("unresolved.exe");
    run(bald_test_support_pe::pe::bald_msvc("entry", &exe).arg("/force:unresolved").arg(&object));
    let (_, text) = pe_section(&exe, b".text");
    let null_thunk = [0xd280_0010u32, 0xf2a0_0010, 0xd61f_0200]; // movz/movk x16, br x16
    for (word, field) in [
        (0, 0x3ff_ffff),    // BL: imm26
        (1, 0x7_ffff << 5), // B.cond: imm19
        (2, 0x7_ffff << 5), // CBZ: imm19
        (3, 0x3fff << 5),   // TBZ: imm14
    ] {
        let instruction = Le::get_at::<u32>(&text, word * 4);
        let target = word * 4 + ((instruction & field) >> field.trailing_zeros()) as usize * 4;
        let thunk: Vec<u32> = (0..3).map(|i| Le::get_at::<u32>(&text, target + i * 4)).collect();
        assert_eq!(thunk, null_thunk, "branch {word} does not reach a null thunk");
    }
    assert_eq!(Le::get_at::<u32>(&text, 16), 0xd280_0001, "ADRP is not `movz x1, #0`");
    assert_eq!(Le::get_at::<u32>(&text, 20), 0x9100_0021, "ADD keeps a zero offset");
    assert_eq!(Le::get_at::<u32>(&text, 24), 0xf940_0022, "LDR keeps a zero offset");
}

#[test]
fn arm64_branch_to_misaligned_symbol_is_rejected() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let code =
        t.cc_target("aarch64-pc-windows-msvc", "misaligned_branch.s", ".text\n.globl entry\nentry:\n b target\n");
    let target =
        t.cc_target("aarch64-pc-windows-msvc", "misaligned_target.s", ".text\n.byte 0\n.globl target\ntarget:\n ret\n");
    let error = run_err(bald("entry", &t.path("misaligned.exe")).arg(&code).arg(&target));
    assert!(error.contains("BRANCH26") && error.contains("misaligned"), "wrong diagnostic: {error}");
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
        r"
volatile int bias = 9;
__declspec(noinline) static int add_bias(int x) { return x + bias; }
int (*volatile dispatch)(int) = add_bias;
int entry(void) { return dispatch(33); }
",
    );
    let exe = t.link_bald("run.exe", "entry", &[&o]);
    let Some(code) = run_arm64_pe_payload(&t, &exe, false) else {
        eprintln!("skipping: qemu-aarch64-static or cross-binutils unavailable");
        return;
    };
    if code != 42 {
        let P { dir } = t;
        let kept = dir.keep();
        panic!("ARM64 PE payload returned {code}, expected 42; retained carrier at {}", kept.display());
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
    if !has("llvm-dlltool") {
        eprintln!("skipping: llvm-dlltool unavailable");
        return;
    }
    // `P::import_lib` targets x86-64, so build the arm64 import library here.
    let def = t.path("k.def");
    std::fs::write(&def, "LIBRARY kernel32.dll\nEXPORTS\nExitProcess\n").unwrap();
    let alib = t.path("kernel32_arm64.lib");
    run(Command::new("llvm-dlltool").args(["-m", "arm64", "-d"]).arg(&def).arg("-l").arg(&alib));
    let o = t.cc_arm64(
        "ai.c",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\nvoid mainCRTStartup(void){ ExitProcess(42); }\n",
    );
    let exe = t.link_bald("ai.exe", "mainCRTStartup", &[&o, &alib]);
    let imp = readobj(&["--coff-imports"], &exe);
    assert!(imp.contains("kernel32.dll") && imp.contains("ExitProcess"), "import missing:\n{imp}");
    // The code must reference the IAT via adrp/ldr and branch (br).
    let dis = run(Command::new("llvm-objdump").args(["-d", "--section=.text"]).arg(&exe));
    assert!(
        dis.contains("adrp") && dis.contains("ldr") && dis.contains("br"),
        "expected adrp/ldr/br to the IAT:\n{dis}"
    );
    let Some(code) = run_arm64_pe_payload(&t, &exe, true) else {
        eprintln!("skipping: qemu-aarch64-static or cross-binutils unavailable");
        return;
    };
    assert_eq!(code, 42, "ARM64 import thunk did not reach the resolved IAT target");
}

/// Two DLLs take three 20-byte import descriptors, which end at a multiple
/// of four. The lookup and address tables after them still start at a
/// multiple of eight, as lld-link places them: an ARM64 `ldr x` reaches an
/// IAT slot only there.
#[test]
fn arm64_import_tables_after_an_odd_descriptor_count_are_aligned() {
    if !tools() || !has("llvm-dlltool") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let mut libraries = Vec::new();
    for (dll, export) in [("kernel32", "ExitProcess"), ("answer", "Answer")] {
        let def = t.path(&format!("{dll}.def"));
        std::fs::write(&def, format!("LIBRARY {dll}.dll\nEXPORTS\n{export}\n")).unwrap();
        let library = t.path(&format!("{dll}_arm64.lib"));
        run(Command::new("llvm-dlltool").args(["-m", "arm64", "-d"]).arg(&def).arg("-l").arg(&library));
        libraries.push(library);
    }
    let object = t.cc_arm64(
        "two_dlls.c",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         __declspec(dllimport) unsigned Answer(void);\n\
         void mainCRTStartup(void){ ExitProcess(Answer()); }\n",
    );
    let exe = t.link_bald("two_dlls.exe", "mainCRTStartup", &[&object, &libraries[0], &libraries[1]]);
    let imports = readobj(&["--coff-imports"], &exe);
    let tables: Vec<u64> = imports
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            line.strip_prefix("ImportLookupTableRVA: ").or_else(|| line.strip_prefix("ImportAddressTableRVA: "))
        })
        .map(hex)
        .collect();
    assert_eq!(tables.len(), 4, "{imports}");
    assert!(tables.iter().all(|rva| rva % 8 == 0), "{imports}");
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
    let object = t
        .cc("ordered.c", "__declspec(dllimport) int same_name(void);\nint mainCRTStartup(void){return same_name();}\n");
    let exe = t.link_bald("ordered.exe", "mainCRTStartup", &[&object, &first, &second]);
    let imports = readobj(&["--coff-imports"], &exe);
    assert!(imports.contains("first.dll"), "{imports}");
    assert!(!imports.contains("second.dll"), "{imports}");

    let reference = t.link_lld("ordered-lld.exe", "mainCRTStartup", &[&object, &first, &second]);
    let reference_imports = readobj(&["--coff-imports"], &reference);
    assert!(reference_imports.contains("first.dll"), "{reference_imports}");
    assert!(!reference_imports.contains("second.dll"), "{reference_imports}");
}

#[test]
fn ordinal_only_import_sets_the_pe32plus_ordinal_flag() {
    if !tools() || !has("llvm-dlltool") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let definition = t.path("ordinal.def");
    std::fs::write(&definition, "LIBRARY ordinal.dll\nEXPORTS\nOrdinalOnly @37 NONAME\n").unwrap();
    let library = t.path("ordinal.lib");
    run(Command::new("llvm-dlltool").args(["-m", "i386:x86-64", "-d"]).arg(&definition).arg("-l").arg(&library));
    let object = t.cc(
        "ordinal.c",
        "__declspec(dllimport) int OrdinalOnly(void);\nint mainCRTStartup(void){return OrdinalOnly();}\n",
    );
    let exe = t.link_bald("ordinal.exe", "mainCRTStartup", &[&object, &library]);

    let import_rva = u64::from(pe_data_directory(&exe, 1).0);
    assert_ne!(import_rva, 0, "missing import directory");
    let descriptor = read_at_rva(&exe, import_rva, 20);
    let lookup_rva = u64::from(Le::get_at::<u32>(&descriptor, 0));
    let lookup = u64::from_le_bytes(read_at_rva(&exe, lookup_rva, 8).try_into().unwrap());
    assert_eq!(lookup, (1u64 << 63) | 37, "wrong ordinal import lookup entry");
}

/// A PE image has one machine type, so AMD64 and ARM64 objects cannot mix.
#[test]
fn mixed_coff_machines_are_rejected() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let amd64 = t.cc("x64.c", "int entry(void){return 1;}\n");
    let arm64 = t.cc_arm64("arm64.c", "int other(void){return 2;}\n");
    let error = run_err(bald("entry", &t.path("mixed.exe")).args([&amd64, &arm64]));
    assert!(error.contains("does not match output machine"), "unexpected diagnostic: {error}");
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
    run(Command::new(bald_executable())
        .args(["--no-fork", "/DLL", "/NOENTRY", "/EXPORT:sum", "/EXPORT:mixed,@7,NONAME", "/EXPORT:aggregate"])
        .arg(format!("/OUT:{}", t.path("delay-provider.dll").display()))
        .arg(format!("/IMPLIB:{}", library.display()))
        .arg(provider));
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
    run(bald_msvc("entry", &image)
        .args(["/ALIGN:16384", "/DELAYLOAD:delay-provider.dll", "/OPT:REF,ICF"])
        .args([&object, &library]));
    let dump = readobj(&["--coff-imports", "--unwind", "--coff-basereloc"], &image);
    for expected in [
        "DelayImport {",
        "delay-provider.dll",
        "FunctionLength: 116",
        "mov fp, sp",
        "stp x29, x30, [sp, #-224]!",
        "ldp x29, x30, [sp], #224",
        "StartOffset: 27",
        "DIR64",
    ] {
        assert!(dump.contains(expected), "missing {expected}: {dump}");
    }
    assert_eq!(pe_data_directory(&image, 13).1, 64);
    assert_eq!(pe_data_directory(&image, 1), (0, 0));
    if cfg!(all(windows, target_arch = "aarch64")) {
        assert_eq!(Command::new(&image).status().unwrap().code(), Some(42));
    } else if let Some(code) =
        run_arm64_pe_payload_on_macos(&t, &image).or_else(|| run_arm64_pe_payload(&t, &image, false))
    {
        assert_eq!(code, 42);
    }
}

/// `clang --target=aarch64-w64-mingw32 -fuse-ld=lld` passes ld.lld's
/// `-m arm64pe`: a GNU-style ARM64 link, whose long options also take one
/// dash. ld.lld's other MinGW emulations name targets Bald does not link.
#[test]
fn ld_lld_arm64pe_emulation_links_arm64_mingw() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc_arm64("m.c", "int mainCRTStartup(void){ return 7; }\n");
    let image = t.path("m.exe");
    run(Command::new(bald_executable())
        .args(["--no-fork", "-m", "arm64pe", "-heap", "0x200000", "-e"])
        .arg("mainCRTStartup")
        .arg("-o")
        .arg(&image)
        .arg(&object));
    assert!(header_field(&image, "Machine").contains("ARM64"));
    assert_eq!(header_field(&image, "SizeOfHeapReserve"), "2097152");
    for (emulation, message) in
        [("thumb2pe", "32-bit ARM (Thumb-2) PE"), ("arm64ecpe", "ARM64EC or ARM64X"), ("arm64xpe", "ARM64EC or ARM64X")]
    {
        let error = run_err(
            Command::new(bald_executable())
                .args(["--no-fork", "-m", emulation, "-o"])
                .arg(t.path("x.exe"))
                .arg(&object),
        );
        assert!(error.contains(message), "{emulation}: {error}");
    }
}

#[test]
fn arm64_branch_addends_reserve_thunks() {
    if !tools() {
        return;
    }
    let t = P::new();
    // The largest positive immediate fits the field by itself; adding
    // target's final position puts the destination just outside reach.
    for (instruction, bits, kind) in [(0x9400_0000u32, 26, 3u16), (0x5400_0000, 19, 15), (0x3600_0000, 14, 16)] {
        let object = t.cc_target(
            "aarch64-pc-windows-msvc",
            "branch.s",
            ".text\n.globl entry\nentry:bl target\nret\n.section .text$target,\"xr\"\n.globl target\ntarget:ret\n",
        );
        let mut bytes = std::fs::read(&object).unwrap();
        let lsb = if bits == 26 { 0 } else { 5 };
        let at = Le::get_at::<u32>(&bytes, 40) as usize;
        bytes[at..at + 4].copy_from_slice(&(instruction | (((1 << (bits - 1)) - 1) << lsb)).to_le_bytes());
        let relocation = Le::get_at::<u32>(&bytes, 44) as usize;
        bytes[relocation + 8..relocation + 10].copy_from_slice(&kind.to_le_bytes());
        std::fs::write(&object, bytes).unwrap();
        for flags in [&[][..], &["/incremental"]] {
            let image = t.path("branch.exe");
            run(Command::new(bald_executable())
                .env("BALD_CACHE", "0")
                .args(["-flavor", "link", "/entry:entry", "/subsystem:console", "/safeseh:no"])
                .arg(format!("/out:{}", image.display()))
                .args(flags)
                .arg(&object));
            let text = pe_section_bytes(&image, b".text");
            let field = (Le::get_at::<u32>(&text, 0) >> lsb) & ((1 << bits) - 1);
            let thunk = ((i64::from(field) << (64 - bits)) >> (64 - bits)) * 4;
            assert!(thunk >= 8, "{bits} {flags:?}: {thunk}");
            assert_eq!(Le::get_at::<u32>(&text, thunk as usize + 8), 0xd61f_0200, "{bits} {flags:?}: br x16");
        }
    }
}
