//! PowerPC64 GOT slots: `@got@dtprel` slots and their dynamic records,
//! addended slots under incremental relinks, per-addend `@got` slots and
//! the indirect GOT slot an `.eh_frame` personality names.

use bald_test_support_base::elf_tools::{available, tools_available};
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::PathBuf;

const TARGETS: [(&str, u32); 3] =
    [("powerpc64le-linux-gnu", 2), ("powerpc64-linux-gnu", 2), ("powerpc64-linux-gnu", 1)];
const R_PPC64_GLOB_DAT: u32 = 20;

fn ready() -> bool {
    tools_available(&["clang", "readelf"])
}

fn lld() -> PathBuf {
    reference_lld_path(Flavor::LdLld)
}

fn big(target: &str) -> bool {
    target.starts_with("powerpc64-")
}

fn u64s(bytes: &[u8], big: bool) -> Vec<u64> {
    let (chunks, _) = bytes.as_chunks::<8>();
    chunks.iter().map(|&chunk| if big { u64::from_be_bytes(chunk) } else { u64::from_le_bytes(chunk) }).collect()
}

fn u32s(bytes: &[u8], big: bool) -> Vec<u32> {
    let (chunks, _) = bytes.as_chunks::<4>();
    chunks.iter().map(|&chunk| if big { u32::from_be_bytes(chunk) } else { u32::from_le_bytes(chunk) }).collect()
}

fn contents(image: &Image, name: &str) -> Vec<u8> {
    image.contents(image.expect(name)).to_vec()
}

fn count(text: &str, what: &str) -> usize {
    text.matches(what).count()
}

/// Whether a `readelf -rW` row of type `kind` names `symbol`.
fn names(relocations: &str, kind: &str, symbol: &str) -> bool {
    relocations.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields.iter().position(|field| *field == kind).and_then(|at| fields.get(at + 2)) == Some(&symbol)
    })
}

#[test]
fn got_dtprel_slots_hold_the_offset_and_imports_take_dtprel64_records() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    for (target, abi) in TARGETS {
        let big = big(target);
        let object = t.obj_for(
            "dtprel",
            target,
            &[],
            &format!(
                ".abiversion {abi}\n.text\n.globl _start\n\
                 _start: addis 3,2,local_tls@got@dtprel@ha\nld 3,local_tls@got@dtprel@l(3)\n\
                 ld 4,local_tls@got@dtprel(2)\naddis 5,2,local_tls@got@dtprel@h\nblr\n\
                 .section .tdata,\"awT\",@progbits\n.zero 16\n\
                 .globl local_tls\n.hidden local_tls\n.type local_tls,@tls_object\nlocal_tls: .quad 7\n"
            ),
        );
        let linkers = if abi == 2 { vec![lld(), t.bald("ld.bfd"), t.bald("ld.lld")] } else { vec![t.bald("ld.bfd")] };
        for linker in &linkers {
            for flags in [&[][..], &["-shared"]] {
                t.link_ok(linker, &[flags, &[&object]].concat());
                let image = Image::read(&t.path("out"));
                let got = contents(&image, ".got");
                let slots = u64s(&got, big);
                assert_eq!(got.len(), 16, "{target} {linker:?} {flags:?}");
                assert!(slots.contains(&(16u64.wrapping_sub(0x8000))), "{target} {linker:?} {flags:?}: {slots:x?}");
                let toc = image.symbols().get(".TOC.").copied().unwrap_or(slots[0]);
                let displacement = (image.expect(".got").addr + 8).wrapping_sub(toc) as i64;
                let words = u32s(&contents(&image, ".text")[..16], big);
                let what = format!("{target} {linker:?} {flags:?}: {words:x?}");
                assert_eq!(i64::from(words[0] & 0xffff), ((displacement + 0x8000) >> 16) & 0xffff, "{what}");
                assert_eq!(i64::from(words[1] & 0xfffc), displacement & 0xfffc, "{what}");
                assert_eq!(i64::from(words[2] & 0xfffc), displacement & 0xfffc, "{what}");
                assert_eq!(i64::from(words[3] & 0xffff), (displacement >> 16) & 0xffff, "{what}");
            }
        }
        let imported = t.obj_for(
            "imported",
            target,
            &[],
            &format!(
                ".abiversion {abi}\n.text\n.globl _start\n_start: addis 3,2,external_tls@got@dtprel@ha\n\
                 ld 3,external_tls@got@dtprel@l(3)\nblr\n"
            ),
        );
        let modes: &[&str] = if abi == 2 { &["ld.bfd", "ld.lld"] } else { &["ld.bfd"] };
        for mode in modes {
            t.link_ok(&t.bald(mode), &["-shared", &imported]);
            let records = t.readelf("-rW");
            assert!(names(&records, "R_PPC64_DTPREL64", "external_tls"), "{target} {mode}: {records}");
        }
    }
}

#[test]
fn addended_got_dtprel_slots_survive_got_reordering() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    let target = "powerpc64le-linux-gnu";
    let object = t.obj_for(
        "addended",
        target,
        &[],
        ".abiversion 2\n.text\n.globl _start\n_start: addis 3,2,local_tls@got@dtprel@ha+8\n\
         ld 3,local_tls@got@dtprel@l+8(3)\nld 4,local_tls@got@dtprel(2)\nblr\n\
         .section .tdata,\"awT\",@progbits\n.zero 16\n\
         .globl local_tls\n.hidden local_tls\n.type local_tls,@tls_object\nlocal_tls: .quad 7,9\n",
    );
    let bald = t.bald("ld.bfd");
    let mut last = None;
    for add_reference in [false, true] {
        let relocation = if add_reference { ".reloc extra,R_PPC64_GOT_DTPREL16_HA,local_tls+16\n" } else { "" };
        let extra = t.obj_for(
            "extra",
            target,
            &[],
            &format!(
                ".abiversion 2\n.data\n.globl extra,local_tls\n.type local_tls,@tls_object\nextra: .long 0\n{relocation}"
            ),
        );
        let args = ["--incremental", "--section-start=.got=0x30000", "--section-start=.tdata=0x60000", &extra, &object];
        let warm = t.link_to_ok(&bald, "out", &[&args[..], &["--stats"]].concat(), true);
        let slots = u64s(&contents(&Image::read(&t.path("out")), ".got"), false);
        let offsets: &[u64] = if add_reference { &[16, 24, 32] } else { &[16, 24] };
        for offset in offsets {
            assert!(slots.contains(&offset.wrapping_sub(0x8000)), "{add_reference}: {slots:x?}");
        }
        last = Some((args.map(str::to_owned), warm));
    }
    let (args, warm) = last.unwrap();
    let args = args.each_ref().map(String::as_str);
    assert!(warm == t.link_to_ok(&bald, "out", &args, false), "warm output differs from fresh");
}

/// The ABI header slot holds r2's TOC pointer. GNU rounds its base down to
/// 256 bytes; it need not be GOT+0x8000. An interposable target needs one
/// GLOB_DAT per distinct slot, carrying each addend; repeated +8 references
/// share a slot.
#[test]
fn got_references_with_addends_take_one_slot_per_addend() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    for target in ["powerpc64le-linux-gnu", "powerpc64-linux-gnu"] {
        let big = big(target);
        let object = t.obj_for(
            "addends",
            target,
            &[],
            ".text\n.globl _start\n_start:\nld 3, value@got(2)\nld 4, value+8@got(2)\n\
             ld 5, value-8@got(2)\nld 6, value+8@got(2)\nblr\n.data\n.globl value\nvalue: .quad 7,8\n",
        );
        let reference = format!("{}-ld", target);
        let mut linkers = vec![t.bald("ld.bfd")];
        if available(&reference) {
            linkers.insert(0, PathBuf::from(&reference));
        } else {
            eprintln!("skipping: {reference} missing; checking bald alone");
        }
        for linker in &linkers {
            t.link_ok(linker, &["--no-relax", "--no-toc-optimize", &object]);
            let image = Image::read(&t.path("out"));
            let got = image.expect(".got");
            let values = u64s(image.contents(got), big);
            let value = image.symbol("value");
            let mut rest = values[1..].to_vec();
            rest.sort_unstable();
            rest.dedup();
            let mut expected = vec![value - 8, value, value + 8];
            expected.sort_unstable();
            assert_eq!(rest, expected, "{linker:?}");
            let immediates: Vec<u32> = u32s(&contents(&image, ".text")[..16], big).iter().map(|w| w & 0xffff).collect();
            assert_eq!(immediates[1], immediates[3], "{linker:?}");
            let mut distinct = immediates.clone();
            distinct.sort_unstable();
            distinct.dedup();
            assert_eq!(distinct.len(), 3, "{linker:?}");
            for (displacement, addend) in immediates.iter().zip([0i64, 8, -8, 8]) {
                let slot = values[0].wrapping_add_signed(i64::from(*displacement as u16 as i16)).wrapping_sub(got.addr);
                assert_eq!(values[slot as usize / 8], value.wrapping_add_signed(addend), "{linker:?}");
            }
            t.link_ok(linker, &["-shared", &object]);
            let relocations = t.readelf("-rW");
            assert_eq!(count(&relocations, "R_PPC64_GLOB_DAT"), 3, "{relocations}");
            assert!(relocations.contains("value + 8") && relocations.contains("value - 8"), "{relocations}");
        }
        let imported = t.obj_for(
            "imported",
            target,
            &[],
            ".text\n.globl _start\n_start:\nld 3, value+8@got(2)\nld 4, value+8@got(2)\nblr\n",
        );
        let bald = t.bald("ld.bfd");
        t.link_to_ok(&bald, "libvalue.so", &["-shared", &object], false);
        t.link_ok(&bald, &[&imported, "libvalue.so"]);
        let relocations = t.readelf("-rW");
        assert_eq!(count(&relocations, "R_PPC64_GLOB_DAT"), 1, "{relocations}");
        assert!(relocations.contains("value + 8"), "{relocations}");
        assert_eq!(Image::read(&t.path("out")).expect(".got").size, 16);
    }
}

/// An absolute (`DW_EH_PE_absptr`) personality naming a shared library's
/// function is rewritten to pcrel|indirect|sdata8 (0x9c) through the GOT
/// slot the loader binds, with no text relocation.
#[test]
fn absolute_personality_becomes_an_indirect_got_slot() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    for (target, abi) in TARGETS {
        let body = if abi == 1 {
            ".section .opd,\"aw\",@progbits\n.globl personality\n.type personality,@function\n\
             personality: .quad .Lbody, .TOC.@tocbase, 0\n.text\n.Lbody: blr\n"
        } else {
            ".text\n.globl personality\n.type personality,@function\npersonality: blr\n"
        };
        let library = t.obj_for("personality", target, &[], &format!(".abiversion {abi}\n{body}"));
        let provider = if abi == 1 { t.bald("ld.bfd") } else { lld() };
        t.link_to_ok(&provider, "libpersonality.so", &["-shared", &library], false);
        let object = t.obj_for(
            "unwind",
            target,
            &[],
            &format!(
                ".abiversion {abi}\n.text\n.globl _start\n_start:\n.cfi_startproc\n\
                 .cfi_personality 0, personality\nblr\n.cfi_endproc\n"
            ),
        );
        t.link_ok(&t.bald("ld.bfd"), &[&object, "libpersonality.so"]);
        let frames = t.readelf("-wf");
        let augmentation = frames.split("Augmentation data:").nth(1).unwrap_or_else(|| panic!("{frames}"));
        assert!(augmentation.trim_start().starts_with("9c"), "{target}: {frames}");
        let relocations = t.readelf("-rW");
        assert!(names(&relocations, "R_PPC64_GLOB_DAT", "personality"), "{target}: {relocations}");
        assert!(!t.readelf("-dW").contains("TEXTREL"), "{target}");
        let image = Image::read(&t.path("out"));
        let eh = contents(&image, ".eh_frame");
        let mut cursor = eh.windows(4).position(|w| w == b"zPR\0").expect("no zPR CIE") + 4;
        for _ in 0..2 {
            while eh[cursor] & 0x80 != 0 {
                cursor += 1;
            }
            cursor += 1;
        }
        cursor += 2;
        assert_eq!(eh[cursor], 0x9c, "{target}");
        let field = cursor + 1;
        let bytes: [u8; 8] = eh[field..field + 8].try_into().unwrap();
        let relative = if big(target) { i64::from_be_bytes(bytes) } else { i64::from_le_bytes(bytes) };
        let slot = image
            .records(".rela.dyn")
            .into_iter()
            .find(|record| record.kind == R_PPC64_GLOB_DAT)
            .unwrap_or_else(|| panic!("{target}: no GLOB_DAT"));
        assert_eq!(
            (image.expect(".eh_frame").addr + field as u64).wrapping_add_signed(relative),
            slot.offset,
            "{target}"
        );
    }
}
