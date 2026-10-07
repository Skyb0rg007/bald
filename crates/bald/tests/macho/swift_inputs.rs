//! Mach-O backend tests: inputs as the Swift toolchain produces them.
//!
//! SwiftPM and Xcode link through `-filelist`, auto-link Swift's static
//! compatibility archives, emit FDEs that name weak functions through
//! relocations, and put metadata address points inside their records as
//! alternate entries. Each surfaced linking swift-format.

use bald_test_support_macho::macho::{Md, exit_code, make_archive, native_sdk};

const WEAK_WITH_DWARF_FRAME: &str = "    .section __TEXT,__text,regular,pure_instructions
    .globl _shared
    .weak_definition _shared
    .private_extern _shared
    .p2align 2
_shared:
    .cfi_startproc
    stp x29, x30, [sp, #-16]!
    .cfi_def_cfa_offset 16
    .cfi_offset w30, -8
    .cfi_offset w29, -16
    .cfi_escape 0x2e, 0x00
    mov w0, #7
    ldp x29, x30, [sp], #16
    ret
    .cfi_endproc
    .subsections_via_symbols
";

/// `-filelist path,dirname` names inputs one per line, under `dirname`.
#[test]
fn filelist_inputs_are_linked_in_place() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    t.cc(
        "main.c",
        "int helper(void); int main(void){ return helper(); }",
    );
    t.cc("helper.c", "int helper(void){ return 23; }");
    let list = t.path("inputs.LinkFileList");
    std::fs::write(&list, "main.o\nhelper.o\n").unwrap();
    let spec = format!("{},{}", list.display(), t.path("").display());
    let exe = t.link_ok(&[], &sdk.with(&["-filelist", &spec]));
    assert_eq!(exit_code(&exe), Some(23));
}

/// A static archive named by an `LC_LINKER_OPTION`, as Swift objects name
/// `libswiftCompatibilityConcurrency.a`, is searched like one on the
/// command line.
#[test]
fn autolinked_static_archive_supplies_definitions() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let archive = make_archive(
        &t,
        "libauto.a",
        &[("auto.c", "int auto_fn(void){ return 31; }")],
    );
    let main = t.cc(
        "main.c",
        "__asm__(\".linker_option \\\"-lauto\\\"\");\n\
         int auto_fn(void); int main(void){ return auto_fn(); }",
    );
    let directory = archive.parent().unwrap().display().to_string();
    let exe = t.link_ok(&[&main], &sdk.with(&["-L", &directory]));
    assert_eq!(exit_code(&exe), Some(31));
}

/// Two objects each place a copy of a weak function whose compact unwind
/// defers to DWARF, and whose FDE names the function by relocation. Each
/// copy's FDE must describe that copy; resolving the relocation to the
/// chosen copy left the other's compact-unwind entry without an FDE.
#[test]
fn weak_copies_keep_their_own_frame_descriptions() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let first = t.cc("first.S", WEAK_WITH_DWARF_FRAME);
    let second = t.cc("second.S", WEAK_WITH_DWARF_FRAME);
    let main = t.cc(
        "main.c",
        "int shared(void); int main(void){ return shared(); }",
    );
    let exe = t.link_ok(&[&main, &first, &second], &sdk.libs());
    assert_eq!(exit_code(&exe), Some(7));
}

/// An alternate entry lies inside the atom before it, so dead stripping
/// keeps the whole record. Swift's type metadata is reached through such an
/// address point, and the runtime reads the words before it.
#[test]
fn alt_entry_keeps_its_enclosing_record() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let record = t.cc(
        "record.S",
        "    .section __DATA,__const\n    .globl _record\n    .p2align 3\n_record:\n\
         \x20   .quad 41\n    .globl _record_ap\n    .alt_entry _record_ap\n_record_ap:\n\
         \x20   .quad 1\n    .subsections_via_symbols\n",
    );
    let main = t.cc(
        "main.c",
        "extern const long record_ap;\n\
         int main(void){ return (int)((&record_ap)[-1] + record_ap); }",
    );
    let exe = t.link_ok(&[&main, &record], &sdk.with(&["-dead_strip"]));
    assert_eq!(exit_code(&exe), Some(42));
}
