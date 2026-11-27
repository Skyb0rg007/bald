//! ICF of COMDAT functions addressed through interior symbols, with
//! alignment, association and member edits, fresh and warm, against lld-link.

use bald_test_support_lld::Flavor;
use bald_test_support_lld::reference_lld_path;
use bald_test_support_pe::coff_object::{
    COMDAT, DATA, READ, RawSection, RawSymbol, TEXT, coff_object, section, section_aux, sym,
};
use bald_test_support_pe::pe::P;
use bald_test_support_pe::pe::bald_as_lld_link;
use bald_test_support_pe::pe::pe_section;
use bald_test_support_pe::pe::tools;
use std::path::PathBuf;
use std::process::Command;

/// An AMD64 COFF object of `sections` and `symbols`.
fn object(t: &P, name: &str, sections: &[RawSection], symbols: &[RawSymbol]) -> PathBuf {
    let path = t.path(&format!("{name}.obj"));
    std::fs::write(&path, coff_object(sections, symbols, 0x8664)).unwrap();
    path
}

/// COMDAT code characteristics aligned to `alignment`.
fn comdat_text(alignment: u32) -> u32 {
    (TEXT & !0xf0_0000) | ((u32::BITS - alignment.leading_zeros()) << 20) | COMDAT
}

/// `.rdata` holding ADDR64 pointers to `f0`, `f1`, `inside0` and `inside1`.
fn refs(t: &P, name: &str) -> PathBuf {
    let names = ["f0", "f1", "inside0", "inside1"];
    let relocations: Vec<_> = (0..4).map(|i| (8 * i, i, 1)).collect();
    object(t, name, &[section(".rdata", &[0; 32], READ, &relocations)], &names.map(|name| sym(name, 0, 0, 2)))
}

struct Image {
    path: PathBuf,
    base: u64,
}

impl Image {
    fn section(&self, name: &str) -> (u64, Vec<u8>) {
        pe_section(&self.path, name.as_bytes())
    }
    fn pointers(&self) -> [u64; 4] {
        let rdata = self.section(".rdata").1;
        std::array::from_fn(|i| u64::from_le_bytes(rdata[8 * i..8 * i + 8].try_into().unwrap()))
    }
}

fn link(t: &P, inputs: &[&PathBuf], flags: &[&str], reference: bool, cache: bool) -> Image {
    let output = t.path(if reference { "lld.exe" } else { "bald.exe" });
    let mut command =
        if reference { Command::new(reference_lld_path(Flavor::LldLink)) } else { bald_as_lld_link(t.dir.path()) };
    let cache = if cache { PathBuf::from(format!("{}.cache", output.display())) } else { PathBuf::from("0") };
    let result = command
        .env("BALD_CACHE", &cache)
        .args(["/entry:entry", "/subsystem:console", "/nodefaultlib", "/safeseh:no", "/opt:noref"])
        .arg(format!("/out:{}", output.display()))
        .args(flags)
        .args(inputs)
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    let bytes = std::fs::read(&output).unwrap();
    let optional = u32::from_le_bytes(bytes[60..64].try_into().unwrap()) as usize + 24;
    let base = u64::from_le_bytes(bytes[optional + 24..optional + 32].try_into().unwrap());
    Image { path: output, base }
}

fn entry(t: &P) -> PathBuf {
    object(t, "entry", &[section(".text", &[0xc3], TEXT, &[])], &[sym("entry", 0, 1, 2)])
}

#[test]
fn interior_symbols_follow_folded_functions_and_their_strictest_alignment() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = entry(&t);
    for alignments in [(1, 64), (64, 1), (4, 128), (128, 4), (4, 8), (8, 4)] {
        let mut objects = vec![entry.clone()];
        for (i, alignment) in [alignments.0, alignments.1].into_iter().enumerate() {
            let text = section(".text$f", &[0x90, 0x90, 0xc3], comdat_text(alignment), &[]);
            let symbols = [
                sym(".text", 0, 1, 3).aux(section_aux(3, 0, 2)),
                sym(&format!("f{i}"), 0, 1, 2),
                sym(&format!("inside{i}"), 1, 1, 2),
            ];
            objects.push(object(&t, &format!("fold{i}"), &[text], &symbols));
        }
        objects.push(refs(&t, "refs"));
        let inputs: Vec<&PathBuf> = objects.iter().collect();
        for reference in [false, true] {
            let image = link(&t, &inputs, &["/opt:icf"], reference, false);
            let [a, b, c, d] = image.pointers();
            assert_eq!((a, b, c, d), (a, a, a + 1, a + 1), "{alignments:?} reference={reference}");
            assert_eq!(a % u64::from(alignments.0.max(alignments.1)), 0, "{alignments:?} reference={reference}");
            let [a, b, _, _] = link(&t, &inputs, &["/opt:noicf"], reference, false).pointers();
            assert_ne!(a, b, "{alignments:?} reference={reference}");
        }
        link(&t, &inputs, &["/opt:icf", "/incremental"], false, true);
    }
}

/// `f<i>`: eight `nop`s then an ADDR64 to `target`, with an interior symbol
/// and optionally an associative `.rdata$a`.
fn member(t: &P, i: usize, alignment: u32, associated: bool) -> PathBuf {
    let code = [vec![0x90; 8], vec![0; 8]].concat();
    let mut sections = vec![section(".text$f", &code, comdat_text(alignment), &[(8, 4, 1)])];
    let mut symbols = vec![
        sym(".text$f", 0, 1, 3).aux(section_aux(16, 1, 2)),
        sym(&format!("f{i}"), 0, 1, 2),
        sym(&format!("inside{i}"), 1, 1, 2),
        sym("target", 0, 0, 2),
    ];
    if associated {
        sections.push(section(".rdata$a", b"assoc!!!", READ | COMDAT, &[]));
        symbols.push(sym(".rdata$a", 0, 2, 3).aux(section_aux(8, 1, 5)));
    }
    object(t, &format!("equiv{i}"), &sections, &symbols)
}

#[test]
fn relocation_equivalent_folds_respect_association_alignment_and_member_edits() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = entry(&t);
    let target = object(&t, "target", &[section(".data", &[0x2a], DATA, &[])], &[sym("target", 0, 1, 2)]);
    let refs = refs(&t, "equiv-refs");
    for section_align in [512, 4096] {
        for associated in [false, true] {
            for aligns in [(1, 64), (64, 1), (16, 16)] {
                let a = member(&t, 0, aligns.0, associated);
                let b = member(&t, 1, aligns.1, associated);
                let extra = member(&t, 2, 256, associated);
                for included in [false, true, false] {
                    let mut inputs = vec![&entry, &target, &a, &b, &refs];
                    if included {
                        inputs.push(&extra);
                    }
                    for (reference, cached) in [(true, false), (false, false), (false, true)] {
                        let align = format!("/align:{section_align}");
                        let flags = ["/opt:icf", "/incremental", &align, "/merge:.text=.code"];
                        let image = link(&t, &inputs, &flags, reference, cached);
                        let context = format!(
                            "align={section_align} associated={associated} {aligns:?} included={included} reference={reference} cached={cached}"
                        );
                        let [first, second, inside0, inside1] = image.pointers();
                        assert_eq!((inside0, inside1), (first + 1, second + 1), "{context}");
                        if associated {
                            assert_eq!(first % u64::from(aligns.0), 0, "{context}");
                            assert_eq!(second % u64::from(aligns.1), 0, "{context}");
                        } else {
                            assert_eq!(first, second, "{context}");
                            let strictest = aligns.0.max(aligns.1).max(if included { 256 } else { 1 });
                            assert_eq!(first % u64::from(strictest), 0, "{context}");
                        }
                        let (rva, code) = image.section(".code");
                        let data = image.base + image.section(".data").0;
                        for pointer in [first, second] {
                            let at = (pointer - image.base - rva) as usize;
                            assert_eq!(code[at..at + 8], [0x90; 8], "{context}");
                            assert_eq!(
                                u64::from_le_bytes(code[at + 8..at + 16].try_into().unwrap()),
                                data,
                                "{context}"
                            );
                        }
                    }
                }
            }
        }
    }
}
