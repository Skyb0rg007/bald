use bald_elf_reports::render_archive_members;
use bald_input_origin::Source;
use bald_input_types::FileId;
use bald_resolve_extract_types::{WhyExtract, WhyReferrer};

/// GNU ld 2.42 (`add_archive_element` in ldmain.c) prints the
/// referring file only when there is one; a member extracted for `-u f4`,
/// `-e f1` or a script's `EXTERN(f2)` reads `libe.a(e4.o)` padded to column
/// 30 followed directly by `(f4)`.
#[test]
fn gnu_archive_section_names_no_file_for_command_line_references() {
    let names = ["libe.a(e2.o)", "libe.a(e3.o)"];
    let why = [
        WhyExtract { member: FileId::from_usize_unchecked(0), referrer: WhyReferrer::CommandLine, symbol: b"f1" },
        WhyExtract {
            member: FileId::from_usize_unchecked(1),
            referrer: WhyReferrer::File(FileId::from_usize_unchecked(0)),
            symbol: b"f2",
        },
    ];
    let name_of = |file: FileId| Source::from(names[file.index()]);
    let text = String::from_utf8(render_archive_members(&why, &name_of)).unwrap();
    assert_eq!(
        text,
        "Archive member included to satisfy reference by file (symbol)\n\n\
         libe.a(e2.o)                  (f1)\n\
         libe.a(e3.o)                  libe.a(e2.o) (f2)\n\n"
    );
}
