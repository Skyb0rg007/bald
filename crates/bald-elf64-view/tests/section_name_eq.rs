mod support;

use bald_elf64_view::Elf64View;
use support::image;

#[test]
fn exact_names_preserve_terminators_prefixes_empty_names_and_offset_bounds() {
    let names = b"\0.ctf\0.ctf.extra\0.ctf\0\0";
    let targets: &[&[u8]] = &[b"", b".ctf", b".ct", b".ctf.extra", b".ctf.extra.more", b".ctf\0", b".ctf\0\0"];
    for offset in (0..=names.len() as u32).chain([u32::MAX]) {
        let bytes = image(names, offset);
        let view = Elf64View::parse(&bytes).unwrap();
        let section = view.section(0).unwrap();
        for &target in targets {
            assert_eq!(
                view.section_name_eq(section, target),
                view.section_name(section) == Some(target),
                "offset={offset}, target={target:?}"
            );
        }
    }
    let bytes = image(names, 1);
    let view = Elf64View::parse(&bytes).unwrap();
    assert!(view.section_name_eq(view.section(0).unwrap(), b".ctf"));
    assert!(!view.section_name_eq(view.section(0).unwrap(), b".ct"));
    let bytes = image(names, 6);
    let view = Elf64View::parse(&bytes).unwrap();
    assert!(!view.section_name_eq(view.section(0).unwrap(), b".ctf"));
    let bytes = image(b"\0.ctf\0\0", 1);
    let view = Elf64View::parse(&bytes).unwrap();
    assert!(!view.section_name_eq(view.section(0).unwrap(), b".ctf\0"));
}

#[test]
fn a_missing_name_terminator_is_rejected_by_the_outer_container() {
    assert!(Elf64View::parse(&image(b"\0.ctf", 1)).is_err());
}
