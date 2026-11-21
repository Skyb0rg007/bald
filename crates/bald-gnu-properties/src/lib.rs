//! `.note.gnu.property` merging and the CET and AArch64 branch-protection
//! requests that adjust it.
mod just_symbols;
use bald_gnu_property_metadata as metadata;
use metadata::pauth::{self, CoreInfo};

use anyhow::{Result, bail};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::sync::atomic::{AtomicBool, Ordering};

use bald_aarch64_encoding::{
    GNU_PROPERTY_AARCH64_FEATURE_1_AND, GNU_PROPERTY_AARCH64_FEATURE_1_BTI, GNU_PROPERTY_AARCH64_FEATURE_1_GCS,
    GNU_PROPERTY_AARCH64_FEATURE_1_PAC,
};
use bald_args_elf::{CetOptions, CetReport};
use bald_elf_types::{
    GNU_PROPERTY_1_NEEDED, GNU_PROPERTY_1_NEEDED_INDIRECT_EXTERN_ACCESS, GNU_PROPERTY_LOPROC,
    GNU_PROPERTY_X86_FEATURE_1_AND, GNU_PROPERTY_X86_FEATURE_1_IBT, GNU_PROPERTY_X86_FEATURE_1_LAM_U48,
    GNU_PROPERTY_X86_FEATURE_1_LAM_U57, GNU_PROPERTY_X86_FEATURE_1_SHSTK, GNU_PROPERTY_X86_ISA_1_NEEDED,
    GNU_PROPERTY_X86_ISA_1_USED,
};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_attrs::{is_and_property, is_or_and_property, is_or_property};
use bald_layout_records::GnuProperty;

/// Merge every input's program properties. Feature bits like CET's IBT/SHSTK
/// are guarantees about every byte of code in the image, so AND-class
/// properties survive only when *every* input object supplies them; OR-class
/// (ISA needed) accumulate; OR_AND-class (x86 ISA/feature used) accumulate
/// but, like AND, survive only when every input supplies them. `-z ibt`/`-z shstk` and the ISA-level
/// options then add their bits, as in ld and mold; on AArch64 `-z force-bti`
/// and `-z gcs=always|never` set or clear theirs, as in ld and lld, and
/// `-z pac-plt` sets PAC under ld.lld only, as each does. An AArch64 object's feature bits may come from its build attributes
/// instead of a note. `lld` picks ld.lld's reports over GNU ld's.
pub fn merge(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    files: &[FileRef<'_>],
    property_inputs: &[InputSectionId],
    just_symbols: &[String],
    cet: CetOptions,
    target: Target,
) -> Result<Vec<GnuProperty>> {
    let Target { x86, aarch64, lld } = target;
    anyhow::ensure!(aarch64 || cet.pauth_report == CetReport::None, "-z pauth-report only supported on AArch64");
    let riscv = files.iter().any(|file| file.e_machine == bald_elf_types::EM_RISCV);
    let mut merged = Merged::default();
    // Virtual COMMON blocks, appended after the objects, carry no notes.
    let virtual_files = (files.iter().rev()).take_while(|file| file.common_storage.is_some()).count();
    let files = &files[..files.len() - virtual_files];
    // A `-b binary` blob (EM_NONE, unlike the IR COMDAT holder Bald makes
    // no groups) holds no code and is never reported as lacking a property.
    // GNU ld still merges it as an input without properties, which clears
    // every AND and OR_AND property; ld.lld merges ELF objects only.
    let has_code = |file: &FileRef<'_>| file.e_machine != 0 && !file.section_features.just_symbols();
    let blob = |file: &FileRef<'_>| {
        file.e_machine == 0 && file.comdat_groups.is_empty() && !file.section_features.just_symbols()
    };
    let member = |file: &&FileRef<'_>| has_code(file) || (!lld && blob(file));
    let code_files = files.iter().filter(member).count();
    // Per-file feature bits, only when a report asks who lacks them.
    let (feature, reports) =
        if riscv && lld { (0xc000_0000, riscv_reports(cet)) } else { feature_reports(cet, x86, aarch64, lld) };
    let report = !reports.is_empty();
    let mut feature_bits = if report { vec![0u32; files.len()] } else { Vec::new() };
    // Every object's note is cold: read and parse them in parallel (Chrome
    // arm64: 10 ms on one thread), then merge in input order.
    // Payloads of other sizes in the properties merged as 4-byte words make a
    // note corrupt; the processor-specific ones are only the target's.
    let four_byte = |kind: u32| {
        if (aarch64 || riscv) && kind == GNU_PROPERTY_AARCH64_FEATURE_1_AND {
            return true;
        }
        (x86 || kind < GNU_PROPERTY_LOPROC)
            && (is_and_property(kind) || is_or_property(kind) || is_or_and_property(kind))
    };
    // `--just-symbols` files are inputs too: GNU ld merges each one's notes
    // as an object's (and reports it), ld.lld reads none and counts each as
    // lacking every feature.
    let just_symbols = just_symbols::read(just_symbols, lld, aarch64, four_byte, diagnostics)?;
    let code_files = code_files + just_symbols.len();
    let parsed = property_inputs
        .par_iter()
        .map(|&section| -> Result<(Vec<(u32, u32)>, metadata::Metadata)> {
            let file = &files[section.file().index()];
            let index = section.section().index();
            let data = file.section_bytes(index)?;
            let align = file.sections.get(index).map_or(0, |shdr| shdr.sh_addralign);
            // As GNU ld does, warn and ignore the file's properties.
            Ok(match metadata::read(data, file.big_endian, file.elf32, align, lld, four_byte, aarch64) {
                Ok(metadata) => metadata,
                Err(corrupt) if corrupt.fatal => bail!("{}: {corrupt}", file.name),
                Err(corrupt) => {
                    diagnostics.warn(format_args!("{}: {corrupt}", file.name));
                    Default::default()
                }
            })
        })
        .collect::<Vec<_>>();
    // Each AArch64 object's GNU_PROPERTY_AARCH64_FEATURE_1_AND, `None` for
    // one with neither a property nor build attributes giving it. An object
    // with both has the bits of either, as in mold.
    let has_aarch64_attributes = AtomicBool::new(false);
    let mut aarch64_bits = if aarch64 {
        files
            .par_iter()
            .map(|file| -> Result<Option<u32>> {
                let Some(section) = file.attributes_section else {
                    return Ok(None);
                };
                has_aarch64_attributes.store(true, Ordering::Relaxed);
                let data = file.section_bytes(section.get() as usize)?;
                Ok(attribute_features(data, file.big_endian))
            })
            .collect::<Result<Vec<_>>>()?
    } else {
        Vec::new()
    };
    let mut metadata = metadata::Metadata::default();
    let mut pauth_inputs: Vec<Option<CoreInfo>> = Vec::new();
    // No extra per-object storage when no note marks this link for PAuth.
    let mut pauth_note_bits =
        if aarch64 && parsed.iter().any(|input| matches!(input, Ok((_, metadata)) if metadata.pauth.is_some())) {
            vec![0u32; files.len()]
        } else {
            Vec::new()
        };
    // The folds count each file once, so one file's notes must be merged
    // together, whatever order its sections were listed in.
    let mut parsed: Vec<_> = property_inputs.iter().copied().zip(parsed).collect();
    if !parsed.is_sorted_by_key(|(section, _)| section.file()) {
        parsed.sort_by_key(|(section, _)| section.file());
    }
    for (section, properties) in parsed {
        debug_assert!(section.file().get() < u32::MAX);
        // SAFETY: finish_link_expanded bounds the finalized file count to
        // u32::MAX, so every zero-based FileId is at most u32::MAX - 1.
        let fi = unsafe { std::num::NonZeroU32::new_unchecked(section.file().get() + 1) };
        let (properties, input_metadata) = properties?;
        if let Some(core) = input_metadata.pauth {
            if pauth_inputs.is_empty() {
                pauth_inputs.resize(files.len(), None);
            }
            if pauth_inputs[section.file().index()].replace(core).is_some() {
                bail!(
                    "{}: multiple GNU_PROPERTY_AARCH64_FEATURE_PAUTH entries are not supported",
                    files[section.file().index()].name
                );
            }
        }
        metadata.merge(input_metadata);
        for (kind, value) in properties {
            if x86 {
                report_isa_level(cet.isa_level_report, files[section.file().index()].name, kind, value);
            }
            if riscv && kind == 0xc000_0000 && value & 5 == 5 {
                bail!("incompatible RISC-V CFI landing-pad properties: UNLABELED and FUNC_SIG");
            }
            match merged.add(fi, kind, value, (x86, aarch64, riscv)) {
                Contribution::Aarch64(value) => {
                    if !pauth_note_bits.is_empty() {
                        pauth_note_bits[section.file().index()] |= value;
                    }
                    let bits = &mut aarch64_bits[section.file().index()];
                    *bits = Some(bits.unwrap_or(0) | value);
                }
                Contribution::And(kind, value) if report && kind == feature => {
                    feature_bits[section.file().index()] |= value;
                }
                Contribution::And(..) | Contribution::Other => {}
            }
        }
    }
    let pauth_core = if aarch64 {
        if has_aarch64_attributes.load(Ordering::Relaxed) {
            // Parse every object's build attributes in parallel; the checks
            // below keep file order for their warnings and errors.
            let read: Vec<_> = files
                .par_iter()
                .map(|file| {
                    let section = file.attributes_section?;
                    Some(file.section_bytes(section.get() as usize).map(|data| {
                        (pauth::attributes(data, file.big_endian), attribute_features(data, file.big_endian))
                    }))
                })
                .collect();
            for ((index, file), read) in files.iter().enumerate().zip(read) {
                let Some(read) = read else {
                    continue;
                };
                let (attributes, features) = read?;
                let attributes = match attributes {
                    Ok(attributes) => attributes,
                    Err(error) if error.fatal => bail!("{}:(.ARM.attributes): {error}", file.name),
                    Err(error) => {
                        diagnostics.warn(format_args!("{}:(.ARM.attributes): {error}", file.name));
                        None
                    }
                };
                let note = pauth_inputs.get(index).copied().flatten();
                if note.is_some()
                    && let Some(bits) = features.filter(|&bits| bits != 0)
                    && pauth_note_bits[index] != bits
                {
                    bail!("{} GNU properties and build attributes have conflicting AArch64 PAuth data", file.name);
                }
                if note.is_some() || attributes.is_some() {
                    if pauth_inputs.is_empty() {
                        pauth_inputs.resize(files.len(), None);
                    }
                    pauth_inputs[index] =
                        pauth::reconcile(note, attributes).map_err(|error| anyhow::anyhow!("{} {error}", file.name))?;
                }
            }
        }
        if pauth_inputs.is_empty() && just_symbols.iter().all(|donor| donor.pauth.is_none()) {
            None
        } else {
            let inputs = files
                .iter()
                .enumerate()
                .filter(|(_, file)| has_code(file))
                .map(|(index, file)| (file.name, pauth_inputs.get(index).copied().flatten()))
                .chain(just_symbols.iter().map(|donor| (donor.name, donor.pauth)));
            pauth::merge(inputs, cet.pauth_report, diagnostics)?
        }
    } else {
        None
    };
    for (index, donor) in just_symbols.iter().enumerate() {
        let properties = &donor.properties;
        let fi = std::num::NonZeroU32::new(u32::try_from(files.len() + index + 1)?).expect("one more than an index");
        let (mut aarch64_value, mut feature_value) = (None, 0);
        for &(kind, value) in properties {
            match merged.add(fi, kind, value, (x86, aarch64, riscv)) {
                Contribution::Aarch64(value) => {
                    aarch64_value = Some(aarch64_value.unwrap_or(0) | value);
                }
                Contribution::And(kind, value) if kind == feature => feature_value |= value,
                Contribution::And(..) | Contribution::Other => {}
            }
        }
        if aarch64 {
            aarch64_bits.push(aarch64_value);
        }
        if report {
            feature_bits.push(feature_value);
        }
    }
    let Merged { and_props, or_and_props, or_props } = merged;
    let mut props: FxHashMap<u32, u32> = and_props
        .into_iter()
        .map(|(kind, fold)| (kind, fold.finish()))
        .chain(or_and_props.into_iter().map(|(kind, fold)| (kind, (fold.value, fold.files))))
        // An object without the property contributes all-zeroes; only
        // properties present in every input object survive the AND. An
        // OR_AND property survives at zero too: every input saying it uses
        // nothing is still said (GNU ld keeps it).
        .filter(|&(kind, (v, n))| n == code_files && (v != 0 || x86 && is_or_and_property(kind)))
        .map(|(kind, (value, ..))| (kind, value))
        .chain(or_props)
        .collect();
    if aarch64 {
        let objects = (aarch64_bits.iter().zip(files)).filter(|(_, file)| member(file));
        let all = (objects.map(|(bits, _)| bits))
            .chain(&aarch64_bits[files.len()..])
            .try_fold(u32::MAX, |all, &bits| Some(all & bits?));
        if let Some(bits) = all.filter(|&bits| bits != 0 && code_files != 0) {
            props.insert(GNU_PROPERTY_AARCH64_FEATURE_1_AND, bits);
        }
        if report {
            feature_bits = aarch64_bits.iter().map(|bits| bits.unwrap_or(0)).collect();
        }
    }
    if x86 {
        let forced = (u32::from(cet.ibt) * GNU_PROPERTY_X86_FEATURE_1_IBT)
            | (u32::from(cet.shstk) * GNU_PROPERTY_X86_FEATURE_1_SHSTK)
            | (u32::from(cet.lam_u48) * GNU_PROPERTY_X86_FEATURE_1_LAM_U48)
            | (u32::from(cet.lam_u57) * GNU_PROPERTY_X86_FEATURE_1_LAM_U57);
        if forced != 0 {
            *props.entry(GNU_PROPERTY_X86_FEATURE_1_AND).or_default() |= forced;
        }
        if cet.isa_level != 0 {
            *props.entry(GNU_PROPERTY_X86_ISA_1_NEEDED).or_default() |= cet.isa_level;
        }
    }
    match cet.indirect_extern_access {
        Some(true) => {
            *props.entry(GNU_PROPERTY_1_NEEDED).or_default() |= GNU_PROPERTY_1_NEEDED_INDIRECT_EXTERN_ACCESS;
        }
        Some(false) => {
            if let Some(value) = props.get_mut(&GNU_PROPERTY_1_NEEDED) {
                *value &= !GNU_PROPERTY_1_NEEDED_INDIRECT_EXTERN_ACCESS;
            }
        }
        None => {}
    }
    if aarch64 {
        let value = props.entry(GNU_PROPERTY_AARCH64_FEATURE_1_AND).or_default();
        *value |= (u32::from(cet.force_bti) * GNU_PROPERTY_AARCH64_FEATURE_1_BTI)
            // LLD marks legacy PAC PLTs unless valid core info already conveys
            // the PAuth ABI; GNU ld only changes its PLT.
            | (u32::from(cet.pac_plt && lld && !pauth_core.is_some_and(CoreInfo::valid)) * GNU_PROPERTY_AARCH64_FEATURE_1_PAC)
            | (u32::from(cet.gcs == Some(true)) * GNU_PROPERTY_AARCH64_FEATURE_1_GCS);
        if cet.gcs == Some(false) {
            *value &= !GNU_PROPERTY_AARCH64_FEATURE_1_GCS;
        }
    }
    if riscv
        && lld
        && let Some(enabled) = cet.zicfiss
    {
        let value = props.entry(0xc000_0000).or_default();
        if enabled {
            *value |= 2;
        } else {
            *value &= !2;
        }
    }
    if report {
        let names = files.iter().map(|file| (file.name, has_code(file)));
        let names = names.chain(just_symbols.iter().map(|donor| (donor.name, true)));
        let inputs = (names.zip(feature_bits)).filter_map(|((name, code), bits)| code.then_some((name, bits)));
        report_missing(diagnostics, inputs, &reports)?;
    }
    let mut props: Vec<GnuProperty> = props
        .into_iter()
        .filter(|&(kind, value)| value != 0 || x86 && is_or_and_property(kind))
        .map(|(kind, value)| GnuProperty::new(kind, value))
        .collect();
    metadata.append(&mut props, files.iter().find(|file| has_code(file)).is_some_and(|file| file.elf32));
    // ld.lld writes only the x86 feature word.
    if lld && x86 {
        props.retain(|property| property.kind == GNU_PROPERTY_X86_FEATURE_1_AND);
    }
    if let Some(core) = pauth_core {
        props.push(core.property());
    }
    props.sort_unstable(); // the gABI requires ascending pr_type order
    Ok(props)
}

/// The property spaces that apply and the personality whose reports and
/// contributor population the merge follows.
#[derive(Clone, Copy)]
pub struct Target {
    /// x86-64 or i386 output.
    pub(crate) x86: bool,
    /// AArch64 output.
    pub(crate) aarch64: bool,
    /// ld.lld rather than GNU ld.
    pub(crate) lld: bool,
}

impl Target {
    pub fn new(x86: bool, aarch64: bool, lld: bool) -> Self {
        Self { x86, aarch64, lld }
    }
}

/// The AND, OR_AND and OR properties merged so far.
#[derive(Default)]
struct Merged {
    and_props: FxHashMap<u32, AndFold>,
    or_and_props: FxHashMap<u32, OrAndFold>,
    or_props: FxHashMap<u32, u32>,
}

/// An AND property: the AND over the files before the current one, the
/// distinct files counted, and the current file with the OR of its notes.
/// Files arrive one after another (`merge` orders them).
struct AndFold {
    earlier: u32,
    files: usize,
    current: Option<(std::num::NonZeroU32, u32)>,
}

impl AndFold {
    fn add(&mut self, fi: std::num::NonZeroU32, value: u32) {
        match &mut self.current {
            Some((file, bits)) if *file == fi => *bits |= value,
            current => {
                if let Some((_, bits)) = *current {
                    self.earlier &= bits;
                }
                self.files += 1;
                *current = Some((fi, value));
            }
        }
    }

    /// The value over every file so far, and how many there were.
    fn finish(&self) -> (u32, usize) {
        (self.earlier & self.current.map_or(0, |(_, bits)| bits), self.files)
    }
}

/// An OR_AND property: the OR of every value, the distinct files counted,
/// and the last file counted.
#[derive(Default)]
struct OrAndFold {
    value: u32,
    files: usize,
    last: Option<std::num::NonZeroU32>,
}

/// What an input's property added that its caller tracks per input.
enum Contribution {
    /// GNU_PROPERTY_AARCH64_FEATURE_1_AND, merged with build attributes.
    Aarch64(u32),
    And(u32, u32),
    Other,
}

impl Merged {
    #[inline(always)]
    fn add(
        &mut self,
        fi: std::num::NonZeroU32,
        kind: u32,
        value: u32,
        (x86, aarch64, riscv): (bool, bool, bool),
    ) -> Contribution {
        if aarch64 && kind == GNU_PROPERTY_AARCH64_FEATURE_1_AND {
            return Contribution::Aarch64(value);
        }
        if kind >= GNU_PROPERTY_LOPROC && !x86 && !(riscv && kind == 0xc000_0000) {
            return Contribution::Other;
        }
        if is_and_property(kind) || (riscv && kind == 0xc000_0000) {
            let fold = self.and_props.entry(kind).or_insert(AndFold { earlier: u32::MAX, files: 0, current: None });
            fold.add(fi, value);
            return Contribution::And(kind, value);
        }
        if is_or_and_property(kind) {
            let fold = self.or_and_props.entry(kind).or_default();
            fold.value |= value;
            if fold.last != Some(fi) {
                fold.files += 1;
                fold.last = Some(fi);
            }
        } else if is_or_property(kind) {
            *self.or_props.entry(kind).or_insert(0) |= value;
        }
        Contribution::Other
    }
}

/// The GNU_PROPERTY_AARCH64_FEATURE_1_AND bits of AArch64 build attributes,
/// where GCC 16 records -mbranch-protection: tag N of the
/// `aeabi_feature_and_bits` subsection (Tag_Feature_BTI, _PAC, _GCS) with
/// value 1 is bit N, as mold reads them. `None` without the subsection. The
/// format is 'A', then subsections of a length (in the target's byte order,
/// counting itself), a NUL-terminated name, an optional flag byte, a type
/// byte (0 for ULEB128 values, 1 for strings), and ULEB128 tag/value pairs.
/// A linker that concatenated several objects' sections (`-r` by one that
/// does not merge them) left several such blobs: each describes some of the
/// code, so their bits AND, and one without the subsection gives none.
fn attribute_features(data: &[u8], big: bool) -> Option<u32> {
    let mut data = data.strip_prefix(b"A")?;
    let (mut all, mut blob, mut blobs) = (None::<u32>, None, 0);
    loop {
        // A new blob: 'A', then a subsection named like every AArch64 one.
        let next_blob = data.first() == Some(&b'A') && data.get(5..11) == Some(b"aeabi_");
        if data.is_empty() || next_blob {
            blobs += 1;
            all = Some(all.unwrap_or(u32::MAX) & blob.unwrap_or(0));
            if data.is_empty() {
                // A lone blob without the subsection says nothing.
                return all.filter(|_| blobs > 1 || blob.is_some());
            }
            (data, blob) = (&data[1..], None);
            continue;
        }
        let length = if big { bald_binary_read::read_u32_be(data, 0)? } else { bald_binary_read::read_u32_le(data, 0)? }
            as usize;
        if !(4..=data.len()).contains(&length) {
            return None;
        }
        let (subsection, rest) = data.split_at(length);
        data = rest;
        let Some(pairs) = subsection[4..].strip_prefix(b"aeabi_feature_and_bits\0") else {
            continue;
        };
        // After the optional flag, the type: string values give no bits.
        if pairs.get(1) != Some(&0) {
            blob = Some(0);
            continue;
        }
        let mut cursor = bald_binary_read::Cursor::new(&pairs[2..]);
        let mut bits = 0;
        while !cursor.is_done() {
            let (Ok(tag), Ok(value)) = (cursor.read_uleb128(), cursor.read_uleb128()) else {
                break;
            };
            if value == 1 && tag < 32 {
                bits |= 1 << tag;
            }
        }
        blob = Some(bits);
    }
}

/// The GNU_PROPERTY_AARCH64_FEATURE_1_AND bits of merged properties.
pub fn aarch64_features(properties: &[GnuProperty]) -> u32 {
    properties
        .iter()
        .find(|property| property.kind == GNU_PROPERTY_AARCH64_FEATURE_1_AND)
        .map_or(0, |property| property.value)
}

/// The merged PAuth platform and schema, including an explicit invalid (0,0).
pub(crate) fn aarch64_pauth(properties: &[GnuProperty]) -> Option<(u64, u64)> {
    properties
        .iter()
        .find(|property| property.kind == pauth::PROPERTY && property.size == 16)
        .map(|property| (u64::from(property.value) | u64::from(property.upper) << 32, property.tail))
}

/// The merged AArch64 build attributes: BTI, PAC and GCS feature bits.
pub fn aarch64_attributes(properties: &[GnuProperty], big: bool) -> Vec<u8> {
    let bits = aarch64_features(properties);
    let name = b"aeabi_feature_and_bits\0";
    let length = (4 + name.len() + 2 + 6) as u32;
    let mut out = vec![b'A'];
    out.extend_from_slice(&if big { length.to_be_bytes() } else { length.to_le_bytes() });
    out.extend_from_slice(name);
    // Optional, ULEB128 values, then Tag_Feature_BTI, _PAC and _GCS.
    out.extend_from_slice(&[1, 0]);
    for tag in 0..3u8 {
        out.extend_from_slice(&[tag, u8::from(bits & 1 << tag != 0)]);
    }
    if let Some((platform, version)) = aarch64_pauth(properties) {
        pauth::append_attributes(&mut out, CoreInfo { platform, version }, big);
    }
    out
}

/// One requested report of inputs lacking a feature bit: the bit, its
/// property name, the option asking, and how to report.
type FeatureReport = (u32, &'static str, &'static str, CetReport);

fn riscv_reports(cet: CetOptions) -> Vec<FeatureReport> {
    [
        (2, "GNU_PROPERTY_RISCV_FEATURE_1_CFI_SS", "zicfiss-report", cet.zicfiss_report),
        (1, "GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED", "zicfilp-unlabeled-report", cet.zicfilp_report),
    ]
    .into_iter()
    .filter(|&(_, _, _, report)| report != CetReport::None)
    .collect()
}

/// The feature word reports read (x86's or AArch64's `FEATURE_1_AND`) and
/// the reports asked for: `-z cet-report` (or a warning under `-z
/// force-ibt`, as lld gives) on x86; `-z bti-report` (or a
/// warning under `-z force-bti`, as ld and lld give) and `-z gcs-report`
/// on AArch64 (GNU requires `-z gcs=always`). GNU ld does not report a bit
/// that `-z ibt`, `-z shstk` or `-z lam-u48`/`-z lam-u57` sets in the
/// output; lld checks the inputs whatever it forces.
fn feature_reports(cet: CetOptions, x86: bool, aarch64: bool, lld: bool) -> (u32, Vec<FeatureReport>) {
    let mut reports = Vec::new();
    if x86 {
        let forced = |set: bool| set && !lld;
        for (bit, name, option, report, forced) in [
            (
                GNU_PROPERTY_X86_FEATURE_1_LAM_U48,
                "GNU_PROPERTY_X86_FEATURE_1_LAM_U48",
                "lam-u48-report",
                cet.lam_u48_report,
                forced(cet.lam_u48),
            ),
            (
                GNU_PROPERTY_X86_FEATURE_1_LAM_U57,
                "GNU_PROPERTY_X86_FEATURE_1_LAM_U57",
                "lam-u57-report",
                cet.lam_u57_report,
                forced(cet.lam_u57),
            ),
            (
                GNU_PROPERTY_X86_FEATURE_1_IBT,
                "GNU_PROPERTY_X86_FEATURE_1_IBT",
                "cet-report",
                cet.report,
                forced(cet.ibt && !cet.force_ibt),
            ),
            (
                GNU_PROPERTY_X86_FEATURE_1_SHSTK,
                "GNU_PROPERTY_X86_FEATURE_1_SHSTK",
                "cet-report",
                cet.report,
                forced(cet.shstk),
            ),
        ] {
            if report != CetReport::None && !forced {
                reports.push((bit, name, option, report));
            }
        }
        if cet.report == CetReport::None && cet.force_ibt {
            let name = "GNU_PROPERTY_X86_FEATURE_1_IBT";
            let report = CetReport::Warning;
            reports.push((GNU_PROPERTY_X86_FEATURE_1_IBT, name, "force-ibt", report));
        }
        return (GNU_PROPERTY_X86_FEATURE_1_AND, reports);
    }
    if aarch64 && (lld || cet.force_bti) {
        let bti = match cet.bti_report {
            Some(report) => Some((report, "bti-report")),
            None => cet.force_bti.then_some((CetReport::Warning, "force-bti")),
        };
        if let Some((report, option)) = bti.filter(|&(report, _)| report != CetReport::None) {
            let name = "GNU_PROPERTY_AARCH64_FEATURE_1_BTI";
            reports.push((GNU_PROPERTY_AARCH64_FEATURE_1_BTI, name, option, report));
        }
    }
    if aarch64 {
        // LLD checks an explicit report independently of the marking policy;
        // GNU ld checks only under `-z gcs=always`.
        let gcs = if lld || cet.gcs == Some(true) {
            cet.gcs_report.unwrap_or(if cet.gcs == Some(true) { CetReport::Warning } else { CetReport::None })
        } else {
            CetReport::None
        };
        if gcs != CetReport::None {
            let report = gcs;
            let name = "GNU_PROPERTY_AARCH64_FEATURE_1_GCS";
            reports.push((GNU_PROPERTY_AARCH64_FEATURE_1_GCS, name, "gcs-report", report));
        }
    }
    (GNU_PROPERTY_AARCH64_FEATURE_1_AND, reports)
}

/// `-z gcs-report-dynamic`, as GNU ld reads it: `-z gcs=always` makes it
/// `warning` unless given, `-z gcs=never` turns it off, and it reports only
/// when the output (whose GNU_PROPERTY_AARCH64_FEATURE_1_AND is `output`) is
/// marked GCS. Name each shared library, given with its feature bits, whose
/// `.note.gnu.property` lacks GNU_PROPERTY_AARCH64_FEATURE_1_GCS.
pub fn report_dynamic<'a>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    dsos: impl IntoIterator<Item = (&'a str, u32)>,
    cet: CetOptions,
    output: u32,
) -> Result<()> {
    let report = match cet.gcs {
        Some(true) => cet.gcs_report_dynamic.unwrap_or(CetReport::Warning),
        Some(false) => CetReport::None,
        None => cet.gcs_report_dynamic.unwrap_or(CetReport::None),
    };
    if report == CetReport::None || output & GNU_PROPERTY_AARCH64_FEATURE_1_GCS == 0 {
        return Ok(());
    }
    let name = "GNU_PROPERTY_AARCH64_FEATURE_1_GCS";
    let option = "gcs-report-dynamic";
    report_missing(diagnostics, dsos, &[(GNU_PROPERTY_AARCH64_FEATURE_1_GCS, name, option, report)])
}

/// Name each input that lacks a reported feature bit, in input order.
fn report_missing<'a>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    inputs: impl IntoIterator<Item = (&'a str, u32)>,
    reports: &[FeatureReport],
) -> Result<()> {
    let mut errors = Vec::new();
    for (file, bits) in inputs {
        for &(bit, name, option, report) in reports {
            if bits & bit != 0 {
                continue;
            }
            let message = format!("{file}: -z {option}: missing {name}");
            match report {
                CetReport::Warning => diagnostics.warn(format_args!("{message}")),
                CetReport::Error => errors.push(message),
                CetReport::None => {}
            }
        }
    }
    if !errors.is_empty() {
        bail!("{}", diagnostics.apply_error_limit(errors).join("\n"));
    }
    Ok(())
}

/// `-z isa-level-report`, in binutils' words: an input's needed (bit 0 of
/// `report`) or used (bit 1) x86-64 ISA levels.
fn report_isa_level(report: u8, file: &str, kind: u32, bits: u32) {
    let label = match kind {
        GNU_PROPERTY_X86_ISA_1_NEEDED if report & 1 != 0 => "needed",
        GNU_PROPERTY_X86_ISA_1_USED if report & 2 != 0 => "used",
        _ => return,
    };
    let levels: Vec<String> = (0..32)
        .map(|bit| 1u32 << bit)
        .filter(|&bit| bits & bit != 0)
        .map(|bit| match bit {
            1 => "x86-64-baseline".to_string(),
            2 => "x86-64-v2".to_string(),
            4 => "x86-64-v3".to_string(),
            8 => "x86-64-v4".to_string(),
            other => format!("<unknown: {other:x}>"),
        })
        .collect();
    if !levels.is_empty() {
        eprintln!("bald: {file}: x86 ISA {label}: {}", levels.join(", "));
    }
}

/// COPY and canonical PLT bindings invalidate indirect-external-access promises.
pub fn finish_bindings(properties: &mut [GnuProperty], forced: Option<bool>, local_bindings: bool) {
    if local_bindings && forced != Some(true) {
        for property in properties {
            if property.kind == GNU_PROPERTY_1_NEEDED {
                property.value &= !GNU_PROPERTY_1_NEEDED_INDIRECT_EXTERN_ACCESS;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{GnuProperty, aarch64_attributes, attribute_features, feature_reports};
    use bald_aarch64_encoding::{GNU_PROPERTY_AARCH64_FEATURE_1_AND, GNU_PROPERTY_AARCH64_FEATURE_1_GCS};
    use bald_args_elf::{CetOptions, CetReport};
    use bald_elf_types::{
        GNU_PROPERTY_X86_FEATURE_1_IBT, GNU_PROPERTY_X86_FEATURE_1_LAM_U48, GNU_PROPERTY_X86_FEATURE_1_LAM_U57,
        GNU_PROPERTY_X86_FEATURE_1_SHSTK,
    };

    fn reported(cet: CetOptions, lld: bool) -> Vec<u32> {
        let (_, reports) = feature_reports(cet, true, false, lld);
        reports.iter().map(|&(bit, ..)| bit).collect()
    }

    #[test]
    fn gnu_skips_reports_of_forced_x86_features() {
        let report = CetOptions {
            report: CetReport::Warning,
            lam_u48_report: CetReport::Warning,
            lam_u57_report: CetReport::Warning,
            ..CetOptions::default()
        };
        let all = [
            GNU_PROPERTY_X86_FEATURE_1_LAM_U48,
            GNU_PROPERTY_X86_FEATURE_1_LAM_U57,
            GNU_PROPERTY_X86_FEATURE_1_IBT,
            GNU_PROPERTY_X86_FEATURE_1_SHSTK,
        ];
        assert_eq!(reported(report, false), all);
        let ibt = CetOptions { ibt: true, ..report };
        assert_eq!(reported(ibt, false), [all[0], all[1], all[3]]);
        let shstk = CetOptions { shstk: true, ..report };
        assert_eq!(reported(shstk, false), [all[0], all[1], all[2]]);
        // `-z lam-u48` sets U57 too.
        let u48 = CetOptions { lam_u48: true, lam_u57: true, ..report };
        assert_eq!(reported(u48, false), [all[2], all[3]]);
        let u57 = CetOptions { lam_u57: true, ..report };
        assert_eq!(reported(u57, false), [all[0], all[2], all[3]]);
        // `-z force-ibt` reports as lld does, and lld reports what it forces.
        let force = CetOptions { ibt: true, force_ibt: true, ..report };
        assert_eq!(reported(force, false), all);
        let forced_all = CetOptions { shstk: true, ..u48 };
        assert_eq!(reported(forced_all, true), all);
    }

    #[test]
    fn gcs_report_policy_matches_gnu_and_lld_reference_matrix() {
        // Actual GNU2.44/LLD23 controls: rows are implicit, always, never;
        // columns are default, none, warning, error.
        let n = CetReport::None;
        let w = CetReport::Warning;
        let e = CetReport::Error;
        let expected = [[[n, n, n, n], [w, n, w, e], [n, n, n, n]], [[n, n, w, e], [w, n, w, e], [n, n, w, e]]];
        for (flavor, lld) in [false, true].into_iter().enumerate() {
            for (policy, gcs) in [None, Some(true), Some(false)].into_iter().enumerate() {
                for (column, gcs_report) in [None, Some(n), Some(w), Some(e)].into_iter().enumerate() {
                    let cet = CetOptions { gcs, gcs_report, ..CetOptions::default() };
                    let (_, reports) = feature_reports(cet, false, true, lld);
                    let actual = reports
                        .iter()
                        .find(|(bit, ..)| *bit == bald_aarch64_encoding::GNU_PROPERTY_AARCH64_FEATURE_1_GCS)
                        .map_or(n, |(_, _, _, report)| *report);
                    assert_eq!(
                        actual, expected[flavor][policy][column],
                        "lld={lld}, gcs={gcs:?}, report={gcs_report:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn lld_gcs_input_reports_do_not_require_forcing_the_output_feature() {
        for gcs in [None, Some(false)] {
            for report in [CetReport::Warning, CetReport::Error] {
                let cet = CetOptions { gcs, gcs_report: Some(report), ..CetOptions::default() };
                assert!(feature_reports(cet, false, true, false).1.is_empty());
                let (feature, reports) = feature_reports(cet, false, true, true);
                assert_eq!(feature, GNU_PROPERTY_AARCH64_FEATURE_1_AND);
                assert_eq!(
                    reports,
                    [(GNU_PROPERTY_AARCH64_FEATURE_1_GCS, "GNU_PROPERTY_AARCH64_FEATURE_1_GCS", "gcs-report", report)]
                );
            }
        }
        for lld in [false, true] {
            let forced = CetOptions { gcs: Some(true), ..CetOptions::default() };
            assert_eq!(feature_reports(forced, false, true, lld).1[0].3, CetReport::Warning);
            let disabled = CetOptions { gcs_report: Some(CetReport::None), ..forced };
            assert!(feature_reports(disabled, false, true, lld).1.is_empty());
        }
    }

    fn blob(bits: u32) -> Vec<u8> {
        let property = GnuProperty::new(GNU_PROPERTY_AARCH64_FEATURE_1_AND, bits);
        aarch64_attributes(&[property], false)
    }

    #[test]
    fn concatenated_attribute_blobs_and_their_bits() {
        assert_eq!(attribute_features(&blob(7), false), Some(7));
        assert_eq!(attribute_features(&[blob(7), blob(5)].concat(), false), Some(5));
        // A blob without the subsection describes code with none of them.
        let pauth = b"A\x19\0\0\0aeabi_pauthabi\0\0\0\x01\0\x02\0";
        assert_eq!(attribute_features(pauth, false), None);
        let mixed = [blob(7), pauth.to_vec()].concat();
        assert_eq!(attribute_features(&mixed, false), Some(0));
        let both = [&pauth[..], &blob(3)[1..]].concat();
        assert_eq!(attribute_features(&both, false), Some(3));
    }
}

#[cfg(test)]
mod repeated_properties {
    use super::Merged;
    use bald_elf_types::GNU_PROPERTY_X86_FEATURE_1_AND;
    #[test]
    fn repeated_notes_or_within_each_file_then_and_across_files() {
        let mut merged = Merged::default();
        let one = std::num::NonZeroU32::new(1).unwrap();
        let two = std::num::NonZeroU32::new(2).unwrap();
        merged.add(one, GNU_PROPERTY_X86_FEATURE_1_AND, 1, (true, false, false));
        merged.add(one, GNU_PROPERTY_X86_FEATURE_1_AND, 2, (true, false, false));
        merged.add(two, GNU_PROPERTY_X86_FEATURE_1_AND, 3, (true, false, false));
        merged.add(two, GNU_PROPERTY_X86_FEATURE_1_AND, 1, (true, false, false));
        assert_eq!(merged.and_props[&GNU_PROPERTY_X86_FEATURE_1_AND].finish(), (3, 2));
    }
}
