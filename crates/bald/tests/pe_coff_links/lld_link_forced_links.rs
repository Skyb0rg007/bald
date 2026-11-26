//! `/force:multiple` and `/force:unresolved` images, against lld-link.

use crate::lld_link_fixture::ARCHES;
use crate::lld_link_fixture::Arch;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::LINKERS;
use crate::lld_link_fixture::available;
use crate::lld_link_fixture::le;

#[test]
fn force_multiple_warns_of_conflicting_absolute_values_and_keeps_the_first() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.entry(Arch::X64, ".data\n.quad foo\n");
    let providers =
        [42, 43].map(|value| f.cc(&format!("abs-{value}"), &format!(".globl foo\n.set foo,{value}\n"), Arch::X64));
    for linker in LINKERS {
        let (image, stderr) =
            f.link(linker, "duplicate", &[&entry, &providers[0], &providers[1]], &["/force:multiple"]);
        assert!(stderr.contains("duplicate") && stderr.contains("foo"), "{stderr}");
        assert_eq!(le(&image.section(b".data")[..8]), 42, "{linker:?}");
    }
}

#[test]
fn force_unresolved_exports_point_missing_roots_at_address_zero() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.entry(Arch::X64, "");
    for linker in LINKERS {
        let (image, stderr) = f.link(linker, "export", &[&entry], &["/force:unresolved", "/export:missing"]);
        assert!(stderr.contains("undefined symbol"), "{stderr}");
        let eat = image.u32(image.directory(0).0 + 28);
        assert_eq!(image.u32(eat), image.base.wrapping_neg() as u32, "{linker:?}");
    }
}

#[test]
fn force_unresolved_entry_is_address_zero() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    for arch in ARCHES {
        let entry = f.entry(arch, "");
        for linker in LINKERS {
            let (image, stderr) = f.link(linker, "entry", &[&entry], &["/entry:missing", "/force:unresolved"]);
            assert!(stderr.contains("undefined symbol"), "{stderr}");
            assert_eq!(image.entry, image.base.wrapping_neg() as u32, "{arch:?} {linker:?}");
        }
    }
}
