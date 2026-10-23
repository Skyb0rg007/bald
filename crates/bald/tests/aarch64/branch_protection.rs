//! AArch64 branch protection: BTI landing pads in linker-made code, `-z
//! pac-plt`, and the options that force, clear or report the
//! `.note.gnu.property` feature bits.
//!
//! A BTI image faults when an indirect branch lands anywhere but a landing
//! pad, and the PLT is reached that way: each entry `br x17`s into PLT0 on a
//! lazy call, and an entry is an import's canonical address in a non-PIE
//! executable. Running needs a BTI-aware loader (glibc 2.32+) and a CPU or
//! QEMU that enforces it, so these tests check the shapes GNU ld and lld
//! produce.

use bald_test_support_base::elf_tools::{
    available, bald_ok, clang_object, readelf_stdout, sym_addr,
};
use bald_test_support_elf::aarch64::{A, tools};
use std::path::{Path, PathBuf};
use std::process::Command;

const BTI: u32 = 1;
const PAC: u32 = 2;
const GCS: u32 = 4;
const BTI_C: u32 = 0xd503_245f;
const AUTIA1716: u32 = 0xd503_219f;
const BR_X17: u32 = 0xd61f_0220;
const STP_X16_X30: u32 = 0xa9bf_7bf0;

/// An assembler `.note.gnu.property` carrying AArch64 feature bits.
fn note(bits: u32) -> String {
    format!(
        r#"
    .section .note.gnu.property,"a"
    .p2align 3
    .long 4, 16, 5
    .asciz "GNU"
    .long 0xc0000000, 4, {bits}, 0
"#
    )
}

fn object(t: &A, name: &str, bits: Option<u32>, body: &str) -> PathBuf {
    let text = format!("{}\n{body}", bits.map(note).unwrap_or_default());
    clang_object(&t.path(name), &text, &["-target", "aarch64-linux-gnu"])
}

/// A shared library exporting `ext` and `ext2`, and an executable calling
/// both through the PLT and taking `ext`'s address (its canonical PLT entry).
fn inputs(t: &A, bits: Option<u32>) -> (PathBuf, PathBuf) {
    let lib = object(
        t,
        "lib.s",
        Some(BTI | PAC | GCS),
        r#"
    .text
    .globl ext, ext2
    .type ext, %function
    .type ext2, %function
ext:
    bti c
    mov w0, #1
    ret
ext2:
    bti c
    mov w0, #2
    ret
"#,
    );
    let so = t.path("libx.so");
    bald_ok(&so, &["-shared", "-soname", "libx.so"], &[&lib]);
    let name = bits.map_or("plain.s".to_string(), |bits| format!("marked{bits}.s"));
    let main = object(
        t,
        &name,
        bits,
        r#"
    .text
    .globl _start
    .type _start, %function
_start:
    bti c
    bl ext
    bl ext2
    adrp x0, ext_ptr
    ldr x0, [x0, :lo12:ext_ptr]
    blr x0
    b .
    .data
    .p2align 3
ext_ptr:
    .xword ext
"#,
    );
    (main, so)
}

fn link(t: &A, out: &str, args: &[&str], inputs: &[&Path]) -> PathBuf {
    let exe = t.path(out);
    let mut all = vec!["-no-pie", "--dynamic-linker", "/lib/ld-linux-aarch64.so.1"];
    all.extend_from_slice(args);
    bald_ok(&exe, &all, inputs);
    exe
}

/// A section's address and bytes, found through `readelf -S`.
fn section(image: &Path, name: &str) -> Option<(u64, Vec<u8>)> {
    let text = readelf_stdout(&["-S", "-W"], image);
    let line = text
        .lines()
        .find(|line| line.split_whitespace().any(|column| column == name))?;
    let columns: Vec<&str> = line.split(']').nth(1)?.split_whitespace().collect();
    let hex = |at: usize| u64::from_str_radix(columns[at], 16).unwrap();
    let (address, offset, size) = (hex(2), hex(3) as usize, hex(4) as usize);
    let file = std::fs::read(image).unwrap();
    Some((address, file[offset..offset + size].to_vec()))
}

fn words(bytes: &[u8]) -> Vec<u32> {
    let (words, _) = bytes.as_chunks::<4>();
    words.iter().map(|&word| u32::from_le_bytes(word)).collect()
}

/// The output's GNU_PROPERTY_AARCH64_FEATURE_1_AND bits; zero without one.
fn features(image: &Path) -> u32 {
    let Some((_, note)) = section(image, ".note.gnu.property") else {
        return 0;
    };
    let words = words(&note);
    // namesz, descsz, type, "GNU\0", then (pr_type, pr_datasz, value, pad).
    let mut at = 4;
    while at + 2 < words.len() {
        if words[at] == 0xc000_0000 {
            return words[at + 2];
        }
        at += 2 + (words[at + 1] as usize).div_ceil(8) * 2;
    }
    0
}

fn dynamic_tags(image: &Path) -> String {
    readelf_stdout(&["-d", "-W"], image)
}

fn plt(image: &Path) -> Vec<u32> {
    words(&section(image, ".plt").expect("no .plt").1)
}

#[test]
fn bti_images_pad_the_plt_and_announce_it() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let (main, so) = inputs(&t, Some(BTI | PAC | GCS));
    let exe = link(&t, "bti", &[], &[&main, &so]);
    assert_eq!(features(&exe), BTI | PAC | GCS);
    let words = plt(&exe);
    // PLT0 opens with the pad entries branch to, then GNU ld's trampoline;
    // the two entries take 24 bytes each, each opening with a pad.
    assert_eq!(words.len(), (32 + 2 * 24) / 4, "{words:08x?}");
    assert_eq!(&words[..2], &[BTI_C, STP_X16_X30], "{words:08x?}");
    assert_eq!(words[5], BR_X17, "{words:08x?}");
    for entry in words[8..].chunks(6) {
        assert_eq!(entry[0], BTI_C, "{words:08x?}");
        assert_eq!(entry[4], BR_X17, "{words:08x?}");
    }
    let tags = dynamic_tags(&exe);
    assert!(tags.contains("0x0000000070000001"), "{tags}");
    assert!(!tags.contains("0x0000000070000003"), "{tags}");
    // Calls and the address taken reach the entries' first byte (the pad).
    let (plt_addr, _) = section(&exe, ".plt").unwrap();
    let (_, data) = section(&exe, ".data").unwrap();
    let ext_ptr = u64::from_le_bytes(data[..8].try_into().unwrap());
    assert!(
        [plt_addr + 32, plt_addr + 56].contains(&ext_ptr),
        "canonical address {ext_ptr:#x} is not an entry of the PLT at {plt_addr:#x}"
    );

    // An input without BTI keeps GNU ld's unpadded 16-byte entries.
    let (plain, _) = inputs(&t, None);
    let exe = link(&t, "plain", &[], &[&plain, &so]);
    assert_eq!(features(&exe), 0);
    let words = plt(&exe);
    assert_eq!(words.len(), (32 + 2 * 16) / 4, "{words:08x?}");
    assert_eq!(words[0], STP_X16_X30, "{words:08x?}");
    assert!(!dynamic_tags(&exe).contains("0x0000000070000001"));
}

#[test]
fn pac_plt_authenticates_entries() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let (main, so) = inputs(&t, None);
    let exe = link(&t, "pac", &["-z", "pac-plt"], &[&main, &so]);
    // GNU ld changes only the PLT; ld.lld also marks the output PAC.
    assert_eq!(features(&exe), 0);
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &lld).unwrap();
    let lld_exe = t.path("pac_lld");
    let output = Command::new(&lld)
        .args(["--no-fork", "-z", "pac-plt", "-o"])
        .arg(&lld_exe)
        .args([&main, &so])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(features(&lld_exe), PAC);
    let words = plt(&exe);
    assert_eq!(words.len(), (32 + 2 * 24) / 4, "{words:08x?}");
    assert_eq!(words[0], STP_X16_X30, "{words:08x?}");
    for entry in words[8..].chunks(6) {
        assert_eq!(&entry[3..5], &[AUTIA1716, BR_X17], "{words:08x?}");
    }
    let tags = dynamic_tags(&exe);
    assert!(tags.contains("0x0000000070000003"), "{tags}");
    assert!(!tags.contains("0x0000000070000001"), "{tags}");

    // With BTI as well: pad, load, authenticate, branch, exactly 24 bytes.
    let (main, _) = inputs(&t, Some(BTI));
    let exe = link(&t, "bti_pac", &["-z", "pac-plt"], &[&main, &so]);
    assert_eq!(features(&exe), BTI);
    for entry in plt(&exe)[8..].chunks(6) {
        assert_eq!(entry[0], BTI_C);
        assert_eq!(&entry[4..6], &[AUTIA1716, BR_X17]);
    }
}

#[test]
fn force_bti_and_reports_name_unmarked_inputs() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let (plain, so) = inputs(&t, None);
    let exe = t.path("forced");
    let output = bald_ok(
        &exe,
        &[
            "-no-pie",
            "--dynamic-linker",
            "/lib/ld-linux-aarch64.so.1",
            "-z",
            "force-bti",
        ],
        &[&plain, &so],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("plain.o: -z force-bti: missing GNU_PROPERTY_AARCH64_FEATURE_1_BTI"),
        "{stderr}"
    );
    assert_eq!(features(&exe), BTI);
    assert_eq!(plt(&exe)[0], BTI_C);

    // `-z bti-report=none` silences it; `=error` fails the link.
    let output = bald_ok(
        &exe,
        &["-no-pie", "-z", "force-bti", "-z", "bti-report=none"],
        &[&plain, &so],
    );
    assert!(!String::from_utf8_lossy(&output.stderr).contains("force-bti"));
    let marked = object(
        &t,
        "helper.s",
        Some(BTI),
        ".text\nhelper:\n    bti c\n    ret\n",
    );
    let failed = Command::new(bald_test_support_base::bald_executable())
        .args([
            "--no-fork",
            "-no-pie",
            "-z",
            "force-bti",
            "-z",
            "bti-report=error",
            "-o",
        ])
        .arg(t.path("refused"))
        .args([&plain, &marked, &so])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(!failed.status.success(), "{stderr}");
    assert!(
        stderr.contains("plain.o: -z bti-report: missing GNU_PROPERTY_AARCH64_FEATURE_1_BTI"),
        "{stderr}"
    );
}

#[test]
fn gcs_options_set_clear_and_report_the_bit() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let (marked, so) = inputs(&t, Some(BTI | GCS));
    let exe = link(&t, "never", &["-z", "gcs=never"], &[&marked, &so]);
    assert_eq!(features(&exe), BTI);
    let exe = link(&t, "implicit", &["-z", "gcs=implicit"], &[&marked, &so]);
    assert_eq!(features(&exe), BTI | GCS);

    let (plain, _) = inputs(&t, None);
    let exe = t.path("always");
    let all = ["-no-pie", "-z", "gcs=always"];
    let output = bald_ok(&exe, &all, &[&plain, &so]);
    assert_eq!(features(&exe), GCS);
    // GCS needs no landing pads.
    assert_eq!(plt(&exe)[0], STP_X16_X30);
    // `-z gcs=always` implies `-z gcs-report=warning`, as in GNU ld and mold.
    let missing = "plain.o: -z gcs-report: missing GNU_PROPERTY_AARCH64_FEATURE_1_GCS";
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(missing), "{stderr}");
    // GNU ld checks objects only under `-z gcs=always`: elsewhere the
    // output is not marked GCS, so nothing lacks it.
    for gcs in ["gcs=implicit", "gcs=never"] {
        let all = ["-no-pie", "-z", gcs, "-z", "gcs-report=error"];
        let output = bald_ok(&t.path("unchecked"), &all, &[&plain, &so]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("gcs-report"), "{gcs}: {stderr}");
    }
    let failed = Command::new(bald_test_support_base::bald_executable())
        .args([
            "--no-fork",
            "-no-pie",
            "-z",
            "gcs=always",
            "-z",
            "gcs-report=error",
            "-o",
        ])
        .arg(t.path("refused"))
        .args([&plain, &so])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(!failed.status.success(), "{stderr}");
    assert!(
        stderr.contains("-z gcs-report: missing GNU_PROPERTY_AARCH64_FEATURE_1_GCS"),
        "{stderr}"
    );
    let bad = Command::new(bald_test_support_base::bald_executable())
        .args(["--no-fork", "-z", "bti-report=loud", "-o"])
        .arg(t.path("bad"))
        .arg(&plain)
        .output()
        .unwrap();
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("bti-report=loud"));
}

#[test]
fn gcs_report_dynamic_names_unmarked_libraries() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    // libx.so is marked BTI, PAC and GCS; liby.so only BTI.
    let (main, marked) = inputs(&t, Some(BTI | GCS));
    let lib = object(
        &t,
        "liby.s",
        Some(BTI),
        ".text\n.globl why\n.type why, %function\nwhy:\n    bti c\n    ret\n",
    );
    let unmarked = t.path("liby.so");
    bald_ok(&unmarked, &["-shared", "-soname", "liby.so"], &[&lib]);
    let stderr =
        |output: std::process::Output| String::from_utf8_lossy(&output.stderr).into_owned();
    let missing = "liby.so: -z gcs-report-dynamic: missing GNU_PROPERTY_AARCH64_FEATURE_1_GCS";

    // Off by default, as in GNU ld.
    let exe = t.path("dynamic");
    let quiet = stderr(bald_ok(&exe, &["-no-pie"], &[&main, &marked, &unmarked]));
    assert!(!quiet.contains("gcs-report-dynamic"), "{quiet}");

    // `-z gcs=always` implies `warning`, whatever `-z gcs-report` says.
    for args in [
        &["-z", "gcs=always"][..],
        &["-z", "gcs=always", "-z", "gcs-report=none"],
    ] {
        let all = [&["-no-pie"][..], args].concat();
        let warned = stderr(bald_ok(&exe, &all, &[&main, &marked, &unmarked]));
        assert!(warned.contains(missing), "{args:?}: {warned}");
        assert!(!warned.contains("libx.so"), "{args:?}: {warned}");
    }
    bald_ok(
        &exe,
        &[
            "-no-pie",
            "-z",
            "gcs=always",
            "-z",
            "gcs-report-dynamic=none",
            "--fatal-warnings",
        ],
        &[&main, &marked, &unmarked],
    );

    let failed = Command::new(bald_test_support_base::bald_executable())
        .args([
            "--no-fork",
            "-no-pie",
            "-z",
            "gcs-report-dynamic=error",
            "-o",
        ])
        .arg(t.path("refused"))
        .args([&main, &marked, &unmarked])
        .output()
        .unwrap();
    let refused = String::from_utf8_lossy(&failed.stderr);
    assert!(!failed.status.success(), "{refused}");
    assert!(refused.contains(missing), "{refused}");
    assert!(!refused.contains("libx.so"), "{refused}");

    // As in GNU ld, libraries are checked only for an output marked GCS:
    // not under `-z gcs=never`, nor when an object lacks the mark.
    let (plain, _) = inputs(&t, Some(BTI));
    for (args, main) in [
        (
            &["-z", "gcs=never", "-z", "gcs-report-dynamic=error"][..],
            &main,
        ),
        (&["-z", "gcs-report-dynamic=error"], &plain),
    ] {
        let all = [&["-no-pie"][..], args].concat();
        let quiet = stderr(bald_ok(&exe, &all, &[main, &marked, &unmarked]));
        assert!(!quiet.contains("gcs-report-dynamic"), "{args:?}: {quiet}");
    }
}

/// AArch64 build attributes as GCC 16 writes them for
/// `-mbranch-protection`: an `aeabi_pauthabi` subsection, then
/// `aeabi_feature_and_bits` giving Tag_Feature_BTI, _PAC and _GCS (tags 0
/// to 2) the value of feature bits 0 to 2.
fn attributes(bits: u32) -> String {
    let pairs: Vec<String> = (0..3)
        .map(|tag| format!("{tag}, {}", bits >> tag & 1))
        .collect();
    format!(
        r#"
    .section .ARM.attributes,"",@0x70000003
    .byte 0x41
    .byte 25, 0, 0, 0
    .asciz "aeabi_pauthabi"
    .byte 0, 0, 1, 0, 2, 0
    .byte 35, 0, 0, 0
    .asciz "aeabi_feature_and_bits"
    .byte 1, 0, {}
"#,
        pairs.join(", ")
    )
}

/// An object whose feature bits come from build attributes, a note, both
/// or neither.
fn attributed(t: &A, name: &str, attrs: Option<u32>, note_bits: Option<u32>) -> PathBuf {
    let body = format!(
        "{}\n{}\n.text\n.globl {name}\n.type {name}, %function\n{name}:\n    bti c\n    ret\n",
        attrs.map(attributes).unwrap_or_default(),
        note_bits.map(note).unwrap_or_default(),
    );
    clang_object(
        &t.path(&format!("{name}.s")),
        &body,
        &["-target", "aarch64-linux-gnu"],
    )
}

#[test]
fn build_attributes_give_feature_bits() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let static_link = |out: &str, args: &[&str], inputs: &[&Path]| {
        let exe = t.path(out);
        let all = [&["-static", "-e", "_start"][..], args].concat();
        (bald_ok(&exe, &all, inputs), exe)
    };
    // Attributes alone, ANDed across objects as notes are.
    let start = attributed(&t, "_start", Some(BTI | PAC | GCS), None);
    let bti = attributed(&t, "bti", Some(BTI), None);
    let (_, exe) = static_link("attrs", &[], &[&start, &bti]);
    assert_eq!(features(&exe), BTI);
    let (_, exe) = static_link("alone", &[], &[&start]);
    assert_eq!(features(&exe), BTI | PAC | GCS);
    // An object with neither source clears every bit.
    let plain = attributed(&t, "plain", None, None);
    let (_, exe) = static_link("plain", &[], &[&start, &plain]);
    assert_eq!(features(&exe), 0);
    // An attribute of 0 is as good as none.
    let zero = attributed(&t, "zero", Some(0), None);
    let (_, exe) = static_link("zero", &[], &[&start, &zero]);
    assert_eq!(features(&exe), 0);
    // Attributes in one object, a note in the other.
    let noted = attributed(&t, "noted", None, Some(BTI | GCS));
    let (_, exe) = static_link("mixed", &[], &[&start, &noted]);
    assert_eq!(features(&exe), BTI | GCS);
    // An object with both has the bits of either.
    let both = attributed(&t, "both", Some(PAC), Some(BTI));
    let (_, exe) = static_link("both", &[], &[&start, &both]);
    assert_eq!(features(&exe), BTI | PAC);

    // `-z force-bti` takes attributes for BTI, and names only the object
    // lacking it.
    let (output, _) = static_link("forced", &["-z", "force-bti"], &[&start, &bti]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("force-bti"), "{stderr}");
    let (output, exe) = static_link("forced_plain", &["-z", "force-bti"], &[&start, &plain]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("plain.o: -z force-bti: missing GNU_PROPERTY_AARCH64_FEATURE_1_BTI"),
        "{stderr}"
    );
    assert!(!stderr.contains("_start.o"), "{stderr}");
    assert_eq!(features(&exe), BTI);
    let (output, _) = static_link("gcs_report", &["-z", "gcs=always"], &[&start, &bti]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("bti.o: -z gcs-report"), "{stderr}");
    assert!(!stderr.contains("_start.o"), "{stderr}");

    // A relocatable link gives the merged note, and merged attributes (as
    // GNU ld does): a later link reads the bits of every object, not just
    // the first one's attributes.
    let relocatable = t.path("merged.o");
    bald_ok(&relocatable, &["-r"], &[&start, &bti]);
    assert_eq!(features(&relocatable), BTI);
    let (_, merged) = section(&relocatable, ".ARM.attributes").unwrap();
    let expected = b"A\x23\0\0\0aeabi_feature_and_bits\0\x01\0\0\x01\x01\0\x02\0";
    assert_eq!(merged, expected);
    let relocatable = t.path("unmarked.o");
    bald_ok(&relocatable, &["-r"], &[&start, &plain]);
    let (_, exe) = static_link("relinked", &[], &[&relocatable]);
    assert_eq!(features(&exe), 0);
}

#[test]
fn corrupt_property_notes_are_not_trusted() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    // GNU ld warns about a note running past its section, a property past
    // its note, or a feature word of another size, and ignores the file's
    // properties, so the output is not marked for code they describe.
    let t = A::new();
    let start = attributed(&t, "_start", Some(BTI | PAC | GCS), None);
    for (name, note, complaint) in [
        ("descsz", ".long 4, 0x100, 5", "size: 0x100"),
        ("datasz", ".long 4, 16, 5", "type (0xc0000000) datasz: 0x5"),
    ] {
        let datasz = if name == "datasz" { 5 } else { 4 };
        let body = format!(
            ".section .note.gnu.property,\"a\"\n.p2align 3\n{note}\n.asciz \"GNU\"\n\
             .long 0xc0000000, {datasz}, 7, 0\n.text\n.globl {name}\n{name}: ret\n"
        );
        let object = clang_object(
            &t.path(&format!("{name}.s")),
            &body,
            &["-target", "aarch64-linux-gnu"],
        );
        let exe = t.path(name);
        let output = bald_ok(&exe, &["-static", "-e", "_start"], &[&start, &object]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!(
                "{name}.o: corrupt GNU_PROPERTY_TYPE (5) {complaint}"
            )),
            "{stderr}"
        );
        assert_eq!(features(&exe), 0, "{name}");
    }
}

#[test]
fn bti_ifunc_stubs_open_with_a_pad() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let main = object(
        &t,
        "ifunc.s",
        Some(BTI),
        r#"
    .text
    .globl _start
    .type _start, %function
_start:
    bti c
    bl pick
    adrp x0, pick_ptr
    b .
impl:
    bti c
    ret
resolver:
    bti c
    adr x0, impl
    ret
    .type pick, %gnu_indirect_function
    .globl pick
    .set pick, resolver
    .data
    .p2align 3
pick_ptr:
    .xword pick
"#,
    );
    let exe = t.path("ifunc");
    bald_ok(&exe, &["-static"], &[&main]);
    let (iplt, stub) = section(&exe, ".iplt").expect("no .iplt");
    let stub = words(&stub);
    assert_eq!(stub[0], BTI_C, "{stub:08x?}");
    assert_eq!(stub[3], 0xd61f_0220, "{stub:08x?}");
    let (_, data) = section(&exe, ".data").unwrap();
    assert_eq!(u64::from_le_bytes(data[..8].try_into().unwrap()), iplt);
}

/// `_start` calls a static function with no landing pad and a global one
/// with `bti c`, both 2 MiB away: past the 1 MiB branch range the test knob
/// sets, so both go through veneers. Exits with 42.
fn far_calls(t: &A, bits: Option<u32>) -> PathBuf {
    let name = bits.map_or("far_plain.s".to_string(), |bits| format!("far{bits}.s"));
    object(
        t,
        &name,
        bits,
        r#"
    .section .text.start,"ax"
    .globl _start
    .type _start, %function
_start:
    bti c
    bl far_local
    mov x19, x0
    bl far_global
    add x0, x0, x19
    mov x8, #93
    svc #0
    .section .text.fill,"ax"
    .space 0x200000
    .section .text.far,"ax"
    .type far_local, %function
far_local:
    mov x0, #40
    ret
    .globl far_global
    .type far_global, %function
far_global:
    bti c
    mov x0, #2
    ret
"#,
    )
}

fn link_far(t: &A, out: &str, object: &Path) -> PathBuf {
    link_far_with(t, out, object, &[])
}

fn link_far_with(t: &A, out: &str, object: &Path, args: &[&str]) -> PathBuf {
    let exe = t.path(out);
    let output = Command::new(bald_test_support_base::bald_executable())
        .args(["--no-fork", "-static", "-e", "_start", "-o"])
        .arg(&exe)
        .arg(object)
        .args(args)
        .env("BALD_INTERNAL_TEST_AARCH64_BRANCH_RANGE", "1048576")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    exe
}

/// The words at `address`, read through the section holding it.
fn words_at(image: &Path, address: u64, count: usize) -> Vec<u32> {
    let text = readelf_stdout(&["-S", "-W"], image);
    let name = text
        .lines()
        .filter_map(|line| {
            let columns: Vec<&str> = line.split(']').nth(1)?.split_whitespace().collect();
            let start = u64::from_str_radix(columns.get(2)?, 16).ok()?;
            let size = u64::from_str_radix(columns.get(4)?, 16).ok()?;
            (start <= address && address < start + size).then(|| columns[0].to_string())
        })
        .next()
        .expect("no section holds the address");
    let (start, bytes) = section(image, &name).unwrap();
    let at = (address - start) as usize;
    words(&bytes[at..at + 4 * count])
}

/// Where the `b` or `bl` at `site` lands.
fn branch_target(image: &Path, site: u64) -> u64 {
    let word = words_at(image, site, 1)[0];
    assert_eq!(
        word & 0x7c00_0000,
        0x1400_0000,
        "not a b/bl at {site:#x}: {word:08x}"
    );
    site.wrapping_add_signed((((word << 6) as i32) >> 4) as i64)
}

/// A veneer's target: `adrp x16, page; add x16, x16, #lo12; br x16`.
fn veneer_target(image: &Path, veneer: u64) -> u64 {
    let code = words_at(image, veneer, 3);
    assert_eq!(
        code[2], 0xd61f_0200,
        "not a veneer at {veneer:#x}: {code:08x?}"
    );
    let page = bald_aarch64_encoding::adr_immediate(code[0]);
    (veneer & !0xfff).wrapping_add_signed(page << 12) + u64::from((code[1] >> 10) & 0xfff)
}

#[test]
fn bti_veneers_reach_unpadded_targets_through_pads() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let exe = link_far(&t, "far_bti", &far_calls(&t, Some(BTI)));
    let start = section(&exe, ".text").map_or(0, |(address, _)| address);
    let local = sym_addr(&exe, "far_local");
    let global = sym_addr(&exe, "far_global");
    let calls = [start + 4, start + 12];
    let [to_local, to_global] = calls.map(|site| veneer_target(&exe, branch_target(&exe, site)));
    // A target with `bti c` is reached directly.
    assert_eq!(to_global, global);
    // One without goes through `bti c; b far_local`, beside it.
    assert_ne!(to_local, local);
    assert_eq!(words_at(&exe, to_local, 1), [BTI_C]);
    assert_eq!(branch_target(&exe, to_local + 4), local);

    // Without BTI the veneer branches straight to it, as before.
    let exe = link_far(&t, "far_plain", &far_calls(&t, None));
    let local = sym_addr(&exe, "far_local");
    let start = section(&exe, ".text").map_or(0, |(address, _)| address);
    assert_eq!(veneer_target(&exe, branch_target(&exe, start + 4)), local);
}

/// QEMU enforces BTI in the guarded pages of a static BTI executable: a
/// veneer that `br x16`s to `far_local` itself would raise SIGILL.
#[test]
fn bti_veneers_run_under_qemu() {
    let qemu = ["qemu-aarch64-static", "qemu-aarch64"]
        .into_iter()
        .find(|qemu| available(qemu));
    let (true, Some(qemu)) = (tools(), qemu) else {
        eprintln!("skipping: no qemu-aarch64 or clang");
        return;
    };
    let t = A::new();
    let exe = link_far(&t, "far_run", &far_calls(&t, Some(BTI)));
    let status = Command::new(qemu)
        .args(["-cpu", "max"])
        .arg(&exe)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(42), "{status:?}");
}

/// Under a linker script the pads keep their room, as lld places them: the
/// script body, replayed at its final address, put the target's input
/// section back over its pad, so `far_local` began `bti c; b` and ran into
/// the pad's `nop`s. Also when the target opens its output section.
#[test]
fn bti_pads_survive_a_linker_script() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let qemu = ["qemu-aarch64-static", "qemu-aarch64"]
        .into_iter()
        .find(|qemu| available(qemu));
    let t = A::new();
    let object = far_calls(&t, Some(BTI));
    for (name, script) in [
        (
            "one",
            "SECTIONS { .text 0x400000 : { *(.text.start) *(.text.fill) *(.text.far) _etext = .; } }",
        ),
        (
            "own",
            "SECTIONS { .text 0x400000 : { *(.text.start) *(.text.fill) }\n\
             .far : { _sfar = .; *(.text.far) _efar = .; } }",
        ),
    ] {
        let path = t.path(&format!("{name}.ld"));
        std::fs::write(&path, script).unwrap();
        let exe = link_far_with(&t, name, &object, &["-T", path.to_str().unwrap()]);
        let local = sym_addr(&exe, "far_local");
        // `mov x0, #40` survives, and the veneer goes through a pad to it.
        assert_eq!(words_at(&exe, local, 1), [0xd280_0500], "{name}");
        let start = sym_addr(&exe, "_start");
        let pad = veneer_target(&exe, branch_target(&exe, start + 4));
        assert_eq!(words_at(&exe, pad, 1), [BTI_C], "{name}");
        assert_eq!(branch_target(&exe, pad + 4), local, "{name}");
        if let Some(qemu) = qemu {
            let status = Command::new(qemu)
                .args(["-cpu", "max"])
                .arg(&exe)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(42), "{name}: {status:?}");
        }
    }
}
