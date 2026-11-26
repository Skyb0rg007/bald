//! PE32+ absolute addresses, export RVAs and ADDR32NB RVAs reconstruct
//! their target or refuse the link, under bald's GNU, MinGW-LLD and lld-link
//! personalities, in full and cached links.

use crate::lld_link_fixture::Image;
use crate::lld_link_fixture::le;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::have;

const X64: &str = "x86_64-windows-msvc";
const ARM64: &str = "aarch64-windows-msvc";
const TARGETS: [&str; 2] = [X64, ARM64];

/// The personalities that link `target`: all three for x86-64, lld-link for
/// ARM64.
fn flavors(target: &str) -> &'static [&'static str] {
    if target == X64 { &["bald", "ld.lld", "lld-link"] } else { &["lld-link"] }
}

/// A console image entered at `entry`, based at `base`.
fn image_flags(flavor: &str, base: u64) -> Vec<String> {
    let flags: Vec<String> = match flavor {
        "lld-link" => ["/entry:entry", "/subsystem:console", "/nodefaultlib", "/opt:noref"].map(String::from).to_vec(),
        _ => ["-m", "i386pep", "-e", "entry", "--subsystem", "console"].map(String::from).to_vec(),
    };
    [flags, personality(flavor, base)].concat()
}

/// A DLL based at `base` exporting `symbol` through `exports.def`.
fn dll_flags(t: &AsmLinks, flavor: &str, base: u64, symbol: &str) -> Vec<String> {
    t.write("exports.def", &format!("EXPORTS\n{symbol}\n"));
    let flags: Vec<String> = match flavor {
        "lld-link" => ["/dll", "/noentry", "/nodefaultlib", "/def:exports.def"].map(String::from).to_vec(),
        _ => ["-m", "i386pep", "--dll", "-e", "entry", "--subsystem", "console", "exports.def"]
            .map(String::from)
            .to_vec(),
    };
    [flags, personality(flavor, base)].concat()
}

/// The base option, and bald's GNU personality as `bald`.
fn personality(flavor: &str, base: u64) -> Vec<String> {
    match flavor {
        "lld-link" => vec![format!("/base:{base:#x}")],
        "bald" => vec![format!("--image-base={base:#x}"), "--personality=gnu".to_owned()],
        _ => vec![format!("--image-base={base:#x}")],
    }
}

/// A cached link and a fresh twin of `objects`, both succeeding or both
/// failing; the cached image when they link.
fn pair(t: &AsmLinks, flavor: &str, flags: &[String], objects: &[&str], success: bool) -> Option<Image> {
    let args: Vec<&str> = flags.iter().map(String::as_str).chain(objects.iter().copied()).collect();
    t.incremental_pair(&t.bald(flavor), &args, success);
    success.then(|| Image::read(&t.path("out")))
}

fn data(image: &Image) -> u32 {
    image.find(b".data").unwrap().rva
}

/// The base relocation sites and the values they hold once the image moves
/// by `delta`.
fn rebased(image: &Image, delta: u64) -> Vec<(u32, u64)> {
    let (mut rva, size) = image.directory(5);
    let end = rva + size;
    let mut sites = Vec::new();
    while rva < end {
        let (page, length) = (image.u32(rva), image.u32(rva + 4));
        assert!(length >= 8 && length % 2 == 0 && rva + length <= end, "block {rva:#x}+{length:#x}");
        for at in (rva + 8..rva + length).step_by(2) {
            let entry = le(image.bytes(at, 2)) as u32;
            let (kind, site) = (entry >> 12, page + (entry & 0xfff));
            let width = match kind {
                0 => continue,
                2 => 2,
                3 => 4,
                10 => 8,
                _ => panic!("base relocation kind {kind}"),
            };
            let mask = if width == 8 { u64::MAX } else { (1 << (8 * width)) - 1 };
            sites.push((site, le(image.bytes(site, width)).wrapping_add(delta) & mask));
        }
        rva += length;
    }
    assert_eq!(rva, end);
    sites
}

fn ready() -> Option<AsmLinks> {
    have(&["clang"]).then(AsmLinks::new)
}

/// A cached valid output must survive a failed changed link.
#[test]
fn addr32_preserves_addresses_or_refuses_the_link() {
    let Some(t) = ready() else { return };
    for target in TARGETS {
        let object =
            t.obj_for("addr32", target, &[], ".text\n.globl entry\nentry:ret\n.data\n.long datum\ndatum:.long 42\n");
        for &flavor in flavors(target) {
            let image = pair(&t, flavor, &image_flags(flavor, 0x40_0000), &[&object], true).unwrap();
            assert_eq!(
                u64::from(image.u32(data(&image))),
                image.base + u64::from(data(&image)) + 4,
                "{target} {flavor}"
            );
            pair(&t, flavor, &image_flags(flavor, 0x1_4000_0000), &[&object], false);
        }
    }
}

/// ARM64 images require ASLR; /FIXED remains an error.
#[test]
fn addr32_is_repaired_by_base_relocations_when_the_image_moves() {
    let Some(t) = ready() else { return };
    for target in [ARM64, X64] {
        let object =
            t.obj_for("rebase", target, &[], ".text\n.globl entry\nentry:ret\n.data\n.long datum-4\ndatum:.long 42\n");
        for fixed in [false, true] {
            let what = format!("{target} fixed={fixed}");
            let flags =
                [image_flags("lld-link", 0x40_0000), vec![if fixed { "/fixed" } else { "/fixed:no" }.to_owned()]]
                    .concat();
            if fixed && target == ARM64 {
                pair(&t, "lld-link", &flags, &[&object], false);
                continue;
            }
            let image = pair(&t, "lld-link", &flags, &[&object], true).unwrap();
            let site = data(&image);
            assert_eq!(u64::from(image.u32(site)), image.base + u64::from(site), "{what}");
            if fixed {
                assert_eq!(image.directory(5), (0, 0), "{what}");
            } else {
                assert_eq!(rebased(&image, 0x23_0000), [(site, image.base + 0x23_0000 + u64::from(site))], "{what}");
            }
        }
    }
}

#[test]
fn guarded_weak_call_links_but_an_ordinary_call_to_absolute_zero_does_not() {
    let Some(t) = ready() else { return };
    let source = |status: u32| {
        format!(
            ".text\n.globl entry\nentry:mov fn_addr(%rip),%rax\ntest %rax,%rax\njz 1f\n\
             sub $40,%rsp\ncall opt_fn\nadd $40,%rsp\nret\n1:mov ${status},%eax\nret\n\
             .data\nfn_addr:.quad opt_fn\n.weak opt_fn\n"
        )
    };
    let zero = t.obj_for("zero", X64, &[], ".globl opt_fn\n.set opt_fn,0\n");
    let ordinary = t.obj_for("ordinary", X64, &[], ".text\n.globl entry\nentry:call opt_fn\nret\n");
    for &flavor in flavors(X64) {
        let flags = image_flags(flavor, 0x1_4000_0000);
        let weak = t.obj_for("weak", X64, &[], &source(37));
        let image = pair(&t, flavor, &flags, &[&weak], true).unwrap();
        assert_eq!(le(image.bytes(data(&image), 8)), 0, "{flavor}");
        let weak = t.obj_for("weak", X64, &[], &source(38));
        pair(&t, flavor, &flags, &[&weak], true);
        pair(&t, flavor, &flags, &[&weak, &zero], true);
        pair(&t, flavor, &flags, &[&ordinary, &zero], false);
    }
}

/// The single export's RVA, read through the export address table.
fn exported_rva(image: &Image) -> u32 {
    let directory = image.directory(0).0;
    assert_eq!(image.u32(directory + 20), 1);
    image.u32(image.u32(directory + 28))
}

/// Source edits at the same base must not reuse a now-invalid export.
#[test]
fn absolute_exports_preserve_addresses_or_fail() {
    let Some(t) = ready() else { return };
    let source = |value: u32| format!(".text\n.globl entry\nentry:ret\n.globl absval\n.set absval,{value:#x}\n");
    for target in TARGETS {
        for &flavor in flavors(target) {
            let object = t.obj_for("absolute", target, &[], &source(0x40_1000));
            let image = pair(&t, flavor, &dll_flags(&t, flavor, 0x40_0000, "absval"), &[&object], true).unwrap();
            assert_eq!(image.base + u64::from(exported_rva(&image)), 0x40_1000, "{target} {flavor}");
            pair(&t, flavor, &dll_flags(&t, flavor, 0x1_4000_0000, "absval"), &[&object], false);
            let object = t.obj_for("absolute", target, &[], &source(0x3f_f000));
            pair(&t, flavor, &dll_flags(&t, flavor, 0x40_0000, "absval"), &[&object], false);
        }
    }
}

#[test]
fn section_and_image_base_exports_remain_representable() {
    let Some(t) = ready() else { return };
    let object = t.obj_for("entry", X64, &[], ".text\n.globl entry\nentry:ret\n");
    for &flavor in flavors(X64) {
        let image = pair(&t, flavor, &dll_flags(&t, flavor, 0x1_4000_0000, "entry"), &[&object], true).unwrap();
        assert_eq!(exported_rva(&image), image.find(b".text").unwrap().rva, "{flavor}");
        let image = pair(&t, flavor, &dll_flags(&t, flavor, 0x1_4000_0000, "__ImageBase"), &[&object], true).unwrap();
        assert_eq!(exported_rva(&image), 0, "{flavor}");
    }
}

#[test]
fn forced_unresolved_exports_do_not_exempt_a_defined_absolute_zero() {
    let Some(t) = ready() else { return };
    let object = t.obj_for("entry", X64, &[], ".text\n.globl entry\nentry:ret\n");
    let flags = [dll_flags(&t, "lld-link", 0x1_4000_0000, "missing"), vec!["/force:unresolved".to_owned()]].concat();
    let args: Vec<&str> = flags.iter().map(String::as_str).chain([object.as_str()]).collect();
    let warning = t.incremental_pair(&t.bald("lld-link"), &args, true);
    assert!(warning.contains("undefined symbol"), "{warning}");
    assert_eq!(exported_rva(&Image::read(&t.path("out"))), 0x1_4000_0000u64.wrapping_neg() as u32);
    let zero = t.obj_for("zero", X64, &[], ".globl missing\n.set missing,0\n");
    pair(&t, "lld-link", &flags, &[&object, &zero], false);
}

#[test]
fn absolute_rvas_reconstruct_the_target_or_fail() {
    let Some(t) = ready() else { return };
    let definition = |value: u32| format!(".globl absval\n.set absval,{value:#x}\n");
    for target in TARGETS {
        let user = t.obj_for("use", target, &[], ".text\n.globl entry\nentry:ret\n.data\n.rva absval\n");
        for &flavor in flavors(target) {
            let absolute = t.obj_for("absolute", target, &[], &definition(0x40_1000));
            let flags = image_flags(flavor, 0x40_0000);
            let image = pair(&t, flavor, &flags, &[&user, &absolute], true).unwrap();
            assert_eq!(image.base + u64::from(image.u32(data(&image))), 0x40_1000, "{target} {flavor}");
            pair(&t, flavor, &image_flags(flavor, 0x1_4000_0000), &[&user, &absolute], false);
            let absolute = t.obj_for("absolute", target, &[], &definition(0x3f_f000));
            pair(&t, flavor, &flags, &[&user, &absolute], false);
        }
    }
}

#[test]
fn forced_missing_rvas_do_not_exempt_a_defined_absolute_zero() {
    let Some(t) = ready() else { return };
    for target in TARGETS {
        let user = t.obj_for("missing", target, &[], ".text\n.globl entry\nentry:ret\n.data\n.rva missing\n");
        let zero = t.obj_for("zero", target, &[], ".globl missing\n.set missing,0\n");
        let flags = [image_flags("lld-link", 0x1_4000_0000), vec!["/force:unresolved".to_owned()]].concat();
        let args: Vec<&str> = flags.iter().map(String::as_str).chain([user.as_str()]).collect();
        let warning = t.incremental_pair(&t.bald("lld-link"), &args, true);
        assert!(warning.contains("undefined symbol"), "{target}: {warning}");
        let image = Image::read(&t.path("out"));
        assert_eq!(image.u32(data(&image)), image.base.wrapping_neg() as u32, "{target}");
        pair(&t, "lld-link", &flags, &[&user, &zero], false);
    }
}
