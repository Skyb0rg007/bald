//! LLD's dllimport wrapping: a local pointer, or the wrapper's own IAT slot.
use anyhow::Result;
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_FILE_MACHINE_I386, IMAGE_SYM_CLASS_EXTERNAL};
use rustc_hash::FxHashSet;

pub fn objects<'a>(
    inputs: &[CoffObject<'_>],
    imported: impl Iterator<Item = &'a [u8]>,
    wrap: &[String],
    machine: u16,
) -> Result<Vec<Vec<u8>>> {
    let defined: FxHashSet<_> = inputs
        .iter()
        .flat_map(|object| {
            object
                .symbols
                .iter()
                .filter(|symbol| {
                    symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && (symbol.section_number != 0 || symbol.value != 0)
                })
                .map(|symbol| object.symbol_name(symbol))
        })
        .collect();
    let referenced: FxHashSet<_> = inputs
        .iter()
        .flat_map(|object| {
            object
                .symbols
                .iter()
                .filter(|symbol| {
                    symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && symbol.section_number == 0
                        && symbol.value == 0
                })
                .map(|symbol| object.symbol_name(symbol))
        })
        .collect();
    let imported: FxHashSet<_> = imported.collect();
    let prefix = if machine == IMAGE_FILE_MACHINE_I386 {
        "_"
    } else {
        ""
    };
    let mut out = Vec::new();
    let mut seen = FxHashSet::default();
    for name in wrap {
        let source = format!("__imp_{prefix}{name}").into_bytes();
        let target = format!("{prefix}__wrap_{name}").into_bytes();
        if !referenced.contains(source.as_slice()) || !seen.insert(source.clone()) {
            continue;
        }
        let slot = [b"__imp_".as_slice(), target.as_slice()].concat();
        if defined.contains(target.as_slice()) {
            out.push(pointer(machine, &source, &slot, &target)?);
        } else if imported.contains(target.as_slice()) {
            out.push(alias(machine, &source, &slot)?);
        }
    }
    Ok(out)
}
fn symbol(
    out: &mut Vec<u8>,
    strings: &mut Vec<u8>,
    name: &[u8],
    section: i16,
    class: u8,
    aux: u8,
) -> Result<()> {
    let mut record = [0; 18];
    if name.len() <= 8 {
        record[..name.len()].copy_from_slice(name);
    } else {
        record[4..8].copy_from_slice(&u32::try_from(strings.len())?.to_le_bytes());
        strings.extend_from_slice(name);
        strings.push(0);
    }
    record[12..14].copy_from_slice(&section.to_le_bytes());
    record[16] = class;
    record[17] = aux;
    out.extend_from_slice(&record);
    Ok(())
}
fn finish(mut out: Vec<u8>, mut strings: Vec<u8>) -> Result<Vec<u8>> {
    let size = u32::try_from(strings.len())?;
    strings[..4].copy_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&strings);
    Ok(out)
}
fn alias(machine: u16, source: &[u8], target: &[u8]) -> Result<Vec<u8>> {
    let mut out = vec![0; 20];
    out[..2].copy_from_slice(&machine.to_le_bytes());
    out[8..12].copy_from_slice(&20u32.to_le_bytes());
    out[12..16].copy_from_slice(&3u32.to_le_bytes());
    let mut strings = vec![0; 4];
    symbol(&mut out, &mut strings, target, 0, 2, 0)?;
    symbol(&mut out, &mut strings, source, 0, 105, 1)?;
    let mut aux = [0; 18];
    aux[4..8].copy_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&aux);
    finish(out, strings)
}
fn pointer(machine: u16, source: &[u8], slot: &[u8], target: &[u8]) -> Result<Vec<u8>> {
    let word = if machine == IMAGE_FILE_MACHINE_I386 {
        4u32
    } else {
        8
    };
    let mut out = vec![0; 60 + word as usize + 10];
    out[..2].copy_from_slice(&machine.to_le_bytes());
    out[2..4].copy_from_slice(&1u16.to_le_bytes());
    let symbols = u32::try_from(out.len())?;
    out[8..12].copy_from_slice(&symbols.to_le_bytes());
    out[12..16].copy_from_slice(&4u32.to_le_bytes());
    out[20..26].copy_from_slice(b".rdata");
    out[36..40].copy_from_slice(&word.to_le_bytes());
    out[40..44].copy_from_slice(&60u32.to_le_bytes());
    out[44..48].copy_from_slice(&(60 + word).to_le_bytes());
    out[52..54].copy_from_slice(&1u16.to_le_bytes());
    let flags = if word == 4 { 0x40300040u32 } else { 0x40400040 };
    out[56..60].copy_from_slice(&flags.to_le_bytes());
    let kind: u16 = if word == 4 {
        6
    } else if machine == 0xaa64 {
        14
    } else {
        1
    };
    out[60 + word as usize + 8..].copy_from_slice(&kind.to_le_bytes());
    let mut strings = vec![0; 4];
    symbol(&mut out, &mut strings, target, 0, 2, 0)?;
    symbol(&mut out, &mut strings, slot, 1, 2, 0)?;
    symbol(&mut out, &mut strings, source, 0, 105, 1)?;
    let mut aux = [0; 18];
    aux[..4].copy_from_slice(&1u32.to_le_bytes());
    aux[4..8].copy_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&aux);
    finish(out, strings)
}
