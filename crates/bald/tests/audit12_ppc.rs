#![cfg(target_os = "linux")]
//! Round-12 audit of PowerPC: branch routing after the stub-group repair,
//! TOC/pcrel interworking, `.toc` placement and TOC-base selection, ELFv1
//! descriptors, ppc32 `.got2`/secure-PLT/TLS, compared with GNU ld 2.42
//! (`powerpc64le-linux-gnu-ld`) and LLD 23 and run under qemu-user.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const AS: &str = "powerpc64le-linux-gnu-as";
const GNU_LD: &str = "powerpc64le-linux-gnu-ld";
const QEMU: &str = "qemu-ppc64le-static";

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn output(command: &mut Command) -> Output {
    command.env("BALD_CACHE", "0").output().expect("spawn")
}

fn describe(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_as(t: &TestDir, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn assemble(t: &TestDir, name: &str, text: &str) -> PathBuf {
    let source = t.path(&format!("{name}.s"));
    std::fs::write(&source, text).unwrap();
    let object = t.path(&format!("{name}.o"));
    let out = output(Command::new(AS).arg(&source).arg("-o").arg(&object));
    assert!(out.status.success(), "{AS} {name}.s failed: {}", describe(&out));
    object
}

/// Exit status of a freestanding ppc64le program under qemu, when qemu is
/// installed.
fn run(exe: &Path) -> Option<i32> {
    if !have(QEMU) {
        return None;
    }
    let out = Command::new("timeout").arg("10").arg(QEMU).arg(exe).output().expect("run qemu");
    Some(out.status.code().unwrap_or(-1))
}

/// A freestanding `_start` that sets up r2 from `.TOC.` and returns the word
/// a small-model `ld rX, .LC@toc(r2)` (`R_PPC64_TOC16_DS`) entry points at
/// (42) as its exit status. This is the usual hand-written ppc64 assembly
/// idiom for reading through the TOC.
const SMALL_MODEL_START: &str = "\t.abiversion 2
\t.text
\t.globl _start
\t.type _start,@function
_start:
\tbcl 20,31,1f
1:\tmflr 12
\taddis 2,12,(.TOC.-1b)@ha
\taddi 2,2,(.TOC.-1b)@l
\tld 3,.LC0@toc(2)
\tld 3,0(3)
\tli 0,1
\tsc
\t.data
v:\t.quad 42
\t.section .toc,\"aw\",@progbits
.LC0:\t.tc v[TC], v
";

/// Severity: rejection. Input: realistic-asm (hand-written `@toc` load with
/// a minimal freestanding linker script; incomplete repair of F870).
///
/// With a SECTIONS script that names only `.text` (or `.text` and `.data`),
/// `.got` and `.toc` are orphans. GNU ld 2.42 drops the empty `.got`,
/// takes the TOC base from the first of `.got`/`.toc` it emits, and so puts
/// `.TOC.` 0x8000 above the `.toc` start; the program loads 42 through the
/// TOC. F870 fixed this for bald's ld.lld personality (`.got` ranked before
/// `.toc`, as LLD does), but bald's GNU personality still emits an 8-byte
/// header-only `.got` *after* the orphan `.toc` and bases `.TOC.` on it, so
/// a one-entry TOC is at `.TOC.` - 0x8008 and the link is refused
/// ("relocation R_PPC64_TOC16_DS against `.toc` is out of range: -32776 …
/// the TOC is too large for -mcmodel=small code"). Same with
/// `SECTIONS { .text … .data … }`, with `.got` named after `.data`, and with
/// `.toc` named but `.got` left orphan. Likely in the GNU-mode orphan rank of
/// `.got` relative to `.toc` (crates/bald-layout-script-orphans) and/or the
/// TOC base choice in crates/bald-layout-dyn-got.
#[test]
fn gnu_ppc64_orphan_toc_under_a_text_only_script_is_within_the_toc_window() {
    if !have(AS) {
        eprintln!("skipping: {AS} not installed");
        return;
    }
    let t = TestDir::new();
    let object = assemble(&t, "start", SMALL_MODEL_START);
    let script = t.path("text.lds");
    std::fs::write(&script, "SECTIONS { . = 0x10000000; .text : { *(.text*) } }\n").unwrap();

    if have(GNU_LD) {
        let reference = t.path("gnu.exe");
        let out = output(Command::new(GNU_LD).arg("-T").arg(&script).arg(&object).arg("-o").arg(&reference));
        assert!(out.status.success(), "GNU ld control failed: {}", describe(&out));
        if let Some(code) = run(&reference) {
            assert_eq!(code, 42, "GNU ld control program");
        }
    }

    let exe = t.path("bald.exe");
    let out = output(
        Command::new(bald_as(&t, "ld")).args(["-m", "elf64lppc", "-T"]).arg(&script).arg(&object).arg("-o").arg(&exe),
    );
    assert!(
        out.status.success(),
        "bald's GNU personality refuses a small-model TOC access that GNU ld links (orphan .toc placed below \
         the header-only .got that anchors .TOC.): {}",
        describe(&out)
    );
    if let Some(code) = run(&exe) {
        assert_eq!(code, 42, "bald-linked program read the wrong TOC entry");
    }
}

/// Severity: rejection. Input: compiler-generated (reduced: a
/// `-mcmodel=medium` translation unit whose `.toc` exceeds 64 KiB, e.g. a
/// large generated table module, linked before a `-mcmodel=small` object or
/// hand-written `@toc` assembly; incomplete repair of F870, whose source is
/// lld's `ppc64-sort-small-cm-relocs.s`).
///
/// LLD 23 partitions the `.toc` input sections so that those of files using
/// small-code-model TOC relocations (`R_PPC64_TOC16_DS` etc.) come first,
/// right after `.got`, inside the 16-bit window around `.TOC.`; the
/// medium-model `.toc` (reached with `@ha`/`@l` pairs) follows. Here
/// `big.o` (9000 `.tc` entries, 72000 bytes) precedes `start.o` on the
/// command line; LLD places `start.o`'s entry at `.TOC.` - 32760 and the
/// program exits 42. GNU ld 2.42 links it too (its default `--toc-sort` does
/// the same). bald keeps command-line order in both personalities, so the
/// small-model entry lands 39240 bytes above `.TOC.` and the link is refused
/// ("relocation R_PPC64_TOC16_DS against `.toc` is out of range: 39240 …").
/// This is not GNU's multi-TOC: the small-model TOC itself is 8 bytes.
/// Likely in the `.toc` input ordering (crates/bald-layout-* section sort).
#[test]
fn ppc64_small_model_toc_sections_are_placed_before_medium_model_ones() {
    if !have(AS) {
        eprintln!("skipping: {AS} not installed");
        return;
    }
    let t = TestDir::new();
    let big = assemble(
        &t,
        "big",
        "\t.abiversion 2\n\t.section .toc,\"aw\",@progbits\n\t.rept 9000\n\t.tc big[TC], big\n\t.endr\n\
         \t.data\nbig:\t.quad 0\n",
    );
    let start = assemble(&t, "start", SMALL_MODEL_START);

    let reference = reference_lld_path(Flavor::LdLld);
    if reference.exists() {
        let exe = t.path("lld.exe");
        let out = output(Command::new(&reference).arg(&big).arg(&start).arg("-o").arg(&exe));
        assert!(out.status.success(), "LLD 23 control failed: {}", describe(&out));
        if let Some(code) = run(&exe) {
            assert_eq!(code, 42, "LLD 23 control program");
        }
    }

    let exe = t.path("bald.exe");
    let out = output(Command::new(bald_as(&t, "ld.lld")).arg(&big).arg(&start).arg("-o").arg(&exe));
    assert!(
        out.status.success(),
        "bald's ld.lld personality does not move the small-code-model .toc in front of the medium-model one \
         as LLD 23 does: {}",
        describe(&out)
    );
    if let Some(code) = run(&exe) {
        assert_eq!(code, 42, "bald-linked program read the wrong TOC entry");
    }
}

/// A small-model relocation in writable data still constrains the TOC order.
#[test]
fn ppc64_non_executable_toc16_relocations_keep_the_small_toc_first() {
    if !have(AS) {
        eprintln!("skipping: {AS} not installed");
        return;
    }
    let t = TestDir::new();
    let big =
        assemble(&t, "big-data-toc", ".abiversion 2\n.section .toc,\"aw\",@progbits\n.rept 9000\n.quad 0\n.endr\n");
    let small = assemble(
        &t,
        "small-data-toc",
        ".abiversion 2\n.text\n.globl _start\n_start:\nli 3,42\nli 0,1\nsc\n\
         .data\n.short .Lslot@toc\n.section .toc,\"aw\",@progbits\n.Lslot:\n.quad 42\n",
    );
    let reference = reference_lld_path(Flavor::LdLld);
    let linkers = [
        ("gnu", PathBuf::from(GNU_LD)),
        ("lld", reference),
        ("bald-gnu", bald_as(&t, "ld")),
        ("bald-lld", bald_as(&t, "ld.lld")),
    ];
    for (name, linker) in linkers {
        if !have(linker.to_str().unwrap()) {
            continue;
        }
        for (order, inputs) in [("inversion", [&big, &small]), ("already-ordered", [&small, &big])] {
            let exe = t.path(&format!("{name}-{order}.exe"));
            let out = output(Command::new(&linker).args(inputs).arg("-o").arg(&exe));
            assert!(out.status.success(), "{name} {order}: {}", describe(&out));
            if let Some(code) = run(&exe) {
                assert_eq!(code, 42, "{name} {order}");
            }
        }
    }
}

/// The TOC16 halfword must fit even when no enclosing instruction is present.
#[test]
fn ppc64_data_toc16_rejects_a_truncated_halfword() {
    if !have(AS) {
        eprintln!("skipping: {AS} not installed");
        return;
    }
    let t = TestDir::new();
    let object = assemble(
        &t,
        "truncated-data-toc",
        ".abiversion 2\n.text\n.globl _start\n_start:\nli 3,42\nli 0,1\nsc\n\
         .data\n.Lfield:\n.byte 0\n.reloc .Lfield,R_PPC64_TOC16,.Lslot\n\
         .section .toc,\"aw\",@progbits\n.Lslot:\n.quad 42\n",
    );
    for driver in ["ld", "ld.lld"] {
        let out = output(Command::new(bald_as(&t, driver)).arg(&object).arg("-o").arg(t.path("bad.exe")));
        assert!(!out.status.success(), "{driver} accepted a one-byte TOC16 field");
        let message = describe(&out);
        assert!(message.contains("R_PPC64_TOC16") && message.contains("out-of-bounds"), "{message}");
    }
}
