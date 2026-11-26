//! ICF of COMDAT functions addressed through interior symbols, with
//! alignment, association and member edits, fresh and warm, against lld-link.

use bald_test_support_lld::Flavor;
use bald_test_support_lld::reference_lld_path;
use bald_test_support_pe::pe::P;
use bald_test_support_pe::pe::bald_as_lld_link;
use bald_test_support_pe::pe::pe_section;
use bald_test_support_pe::pe::tools;
use std::path::PathBuf;
use std::process::Command;

const TEXT: u32 = 0x6010_0020;
const DATA: u32 = 0xc010_0040;
const READ: u32 = 0x4010_0040;

struct Section<'a> {
    name: &'a str,
    body: Vec<u8>,
    chars: u32,
    /// (offset, symbol index, type)
    relocations: Vec<(u32, u32, u16)>,
}

struct Symbol {
    name: String,
    value: u32,
    section: i16,
    class: u8,
    aux: Vec<u8>,
}

fn symbol(name: &str, value: u32, section: i16, class: u8) -> Symbol {
    Symbol { name: name.to_owned(), value, section, class, aux: Vec::new() }
}

/// An AMD64 COFF object of `sections` and `symbols`.
fn object(t: &P, name: &str, sections: &[Section], symbols: &[Symbol]) -> PathBuf {
    let mut data = vec![0u8; 20 + 40 * sections.len()];
    data[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    data[2..4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
    let mut strings = vec![0u8; 4];
    let put = |data: &mut Vec<u8>, at: usize, value: u32| data[at..at + 4].copy_from_slice(&value.to_le_bytes());
    for (i, section) in sections.iter().enumerate() {
        let at = 20 + i * 40;
        assert!(section.name.len() <= 8);
        data[at..at + section.name.len()].copy_from_slice(section.name.as_bytes());
        put(&mut data, at + 16, section.body.len() as u32);
        let offset = data.len() as u32;
        put(&mut data, at + 20, offset);
        data.extend(&section.body);
        let offset = data.len() as u32;
        put(&mut data, at + 24, offset);
        data[at + 32..at + 34].copy_from_slice(&(section.relocations.len() as u16).to_le_bytes());
        put(&mut data, at + 36, section.chars);
        for &(offset, index, kind) in &section.relocations {
            data.extend(offset.to_le_bytes());
            data.extend(index.to_le_bytes());
            data.extend(kind.to_le_bytes());
        }
    }
    let table = data.len();
    for symbol in symbols {
        if symbol.name.len() <= 8 {
            let mut encoded = [0u8; 8];
            encoded[..symbol.name.len()].copy_from_slice(symbol.name.as_bytes());
            data.extend(encoded);
        } else {
            data.extend(0u32.to_le_bytes());
            data.extend((strings.len() as u32).to_le_bytes());
            strings.extend(symbol.name.as_bytes());
            strings.push(0);
        }
        data.extend(symbol.value.to_le_bytes());
        data.extend(symbol.section.to_le_bytes());
        data.extend(0u16.to_le_bytes());
        data.extend([symbol.class, (symbol.aux.len() / 18) as u8]);
        data.extend(&symbol.aux);
    }
    let count = ((data.len() - table) / 18) as u32;
    put(&mut data, 8, table as u32);
    put(&mut data, 12, count);
    let length = strings.len() as u32;
    strings[..4].copy_from_slice(&length.to_le_bytes());
    data.extend(strings);
    let path = t.path(&format!("{name}.obj"));
    std::fs::write(&path, data).unwrap();
    path
}

/// A section definition's auxiliary record.
fn section_aux(length: u32, number: u16, selection: u8) -> Vec<u8> {
    let mut aux = vec![0u8; 18];
    aux[..4].copy_from_slice(&length.to_le_bytes());
    aux[12..14].copy_from_slice(&number.to_le_bytes());
    aux[14] = selection;
    aux
}

/// COMDAT code characteristics aligned to `alignment`.
fn comdat_text(alignment: u32) -> u32 {
    (TEXT & !0xf0_0000) | ((u32::BITS - alignment.leading_zeros()) << 20) | 0x1000
}

/// `.rdata` holding ADDR64 pointers to `f0`, `f1`, `inside0` and `inside1`.
fn refs(t: &P, name: &str) -> PathBuf {
    let names = ["f0", "f1", "inside0", "inside1"];
    let relocations = (0..4).map(|i| (8 * i, i, 1)).collect();
    let section = Section { name: ".rdata", body: vec![0; 32], chars: READ, relocations };
    object(t, name, &[section], &names.map(|name| symbol(name, 0, 0, 2)))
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
    let text = Section { name: ".text", body: vec![0xc3], chars: TEXT, relocations: Vec::new() };
    object(t, "entry", &[text], &[symbol("entry", 0, 1, 2)])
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
            let text = Section {
                name: ".text$f",
                body: vec![0x90, 0x90, 0xc3],
                chars: comdat_text(alignment),
                relocations: vec![],
            };
            let section = Symbol { aux: section_aux(3, 0, 2), ..symbol(".text", 0, 1, 3) };
            let symbols = [section, symbol(&format!("f{i}"), 0, 1, 2), symbol(&format!("inside{i}"), 1, 1, 2)];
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
    let mut sections =
        vec![Section { name: ".text$f", body: code, chars: comdat_text(alignment), relocations: vec![(8, 4, 1)] }];
    let mut symbols = vec![
        Symbol { aux: section_aux(16, 1, 2), ..symbol(".text$f", 0, 1, 3) },
        symbol(&format!("f{i}"), 0, 1, 2),
        symbol(&format!("inside{i}"), 1, 1, 2),
        symbol("target", 0, 0, 2),
    ];
    if associated {
        sections.push(Section {
            name: ".rdata$a",
            body: b"assoc!!!".to_vec(),
            chars: READ | 0x1000,
            relocations: vec![],
        });
        symbols.push(Symbol { aux: section_aux(8, 1, 5), ..symbol(".rdata$a", 0, 2, 3) });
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
    let data = Section { name: ".data", body: vec![0x2a], chars: DATA, relocations: vec![] };
    let target = object(&t, "target", &[data], &[symbol("target", 0, 1, 2)]);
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
