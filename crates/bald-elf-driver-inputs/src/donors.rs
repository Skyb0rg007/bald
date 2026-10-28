//! Donor symbols enter ordinary extraction and resolution at their input positions.
use anyhow::Result;
use bald_args_elf::LinkArgs;
use bald_elf_abi::{Ehdr, Shdr, Sym};
use bald_elf_types::{
    EI_TRANSCODED_MSB, EI_WIDENED_ELF32, ET_REL, SHN_ABS, SHN_COMMON, SHT_STRTAB, SHT_SYMTAB,
};
use bald_input_load::{InputContext, mmap_input};
use bald_input_types::{FileRef, GsymMeta, RawInput};
use bytemuck::Zeroable;
use std::{borrow::Cow, path::Path};

pub(super) fn object<'a>(
    context: &InputContext<'a>,
    path: &str,
    lld: bool,
    target: Option<(u16, bool, bool, u32)>,
) -> Result<Option<FileRef<'a>>> {
    let storage = context.storage();
    let original = mmap_input(context, Path::new(path))?;
    let elf32 = original.get(4) == Some(&1) || original.get(EI_WIDENED_ELF32) == Some(&1);
    let big_endian = original.get(5) == Some(&2) || original.get(EI_TRANSCODED_MSB) == Some(&2);
    let data = if bald_input_elf32::needs_transcoding(original) {
        bald_input_elf32::transcode(storage, path, original)?
    } else {
        original
    };
    let borrowed = super::parse_just_symbols(path, data, lld)?;
    if borrowed.is_empty() {
        return Ok(None);
    }
    let mut header: Ehdr = bytemuck::pod_read_unaligned(&data[..std::mem::size_of::<Ehdr>()]);
    let mut names = vec![0];
    let mut symbols = vec![Sym::zeroed()];
    for symbol in &borrowed {
        symbols.push(Sym {
            st_name: u32::try_from(names.len())?,
            st_info: (symbol.binding << 4) | symbol.sym_type,
            st_other: symbol.visibility,
            st_shndx: if lld && symbol.common {
                SHN_COMMON
            } else {
                SHN_ABS
            },
            st_value: if !lld && symbol.common {
                0
            } else {
                symbol.value
            },
            st_size: symbol.size,
        });
        names.extend_from_slice(&symbol.name);
        names.push(0);
    }
    let sections_at = std::mem::size_of::<Ehdr>();
    let names_at = sections_at + 4 * std::mem::size_of::<Shdr>();
    let symbols_at = (names_at + names.len() + 7) & !7;
    let section_names_at = symbols_at + std::mem::size_of_val(symbols.as_slice());
    let section_names = b"\0.symtab\0.strtab\0.shstrtab\0";
    header.e_type = ET_REL;
    header.e_entry = 0;
    header.e_phoff = 0;
    header.e_phnum = 0;
    header.e_phentsize = 0;
    header.e_shoff = sections_at as u64;
    header.e_shnum = 4;
    header.e_shstrndx = 3;
    header.e_ehsize = std::mem::size_of::<Ehdr>() as u16;
    header.e_shentsize = std::mem::size_of::<Shdr>() as u16;
    let sections = [
        Shdr::zeroed(),
        Shdr {
            sh_name: 1,
            sh_type: SHT_SYMTAB,
            sh_offset: symbols_at as u64,
            sh_size: std::mem::size_of_val(symbols.as_slice()) as u64,
            sh_link: 2,
            sh_info: 1,
            sh_addralign: 8,
            sh_entsize: std::mem::size_of::<Sym>() as u64,
            ..Shdr::zeroed()
        },
        Shdr {
            sh_name: 9,
            sh_type: SHT_STRTAB,
            sh_offset: names_at as u64,
            sh_size: names.len() as u64,
            sh_addralign: 1,
            ..Shdr::zeroed()
        },
        Shdr {
            sh_name: 17,
            sh_type: SHT_STRTAB,
            sh_offset: section_names_at as u64,
            sh_size: section_names.len() as u64,
            sh_addralign: 1,
            ..Shdr::zeroed()
        },
    ];
    let mut bytes = vec![0; section_names_at + section_names.len()];
    bytes[..sections_at].copy_from_slice(bytemuck::bytes_of(&header));
    bytes[sections_at..names_at].copy_from_slice(bytemuck::cast_slice(&sections));
    bytes[names_at..names_at + names.len()].copy_from_slice(&names);
    bytes[symbols_at..section_names_at].copy_from_slice(bytemuck::cast_slice(&symbols));
    bytes[section_names_at..].copy_from_slice(section_names);
    let file = bald_input_parse::parse_object(
        storage,
        storage.retain(path.to_owned()).as_str(),
        storage.retain(bytes).as_slice(),
    )?;
    file.elf32 = elf32;
    file.big_endian = big_endian;
    if !lld && let Some((machine, elf32, big_endian, flags)) = target {
        file.e_machine = machine;
        file.elf32 = elf32;
        file.big_endian = big_endian;
        file.e_flags = flags;
    }
    file.section_features = file.section_features.with_just_symbols();
    let mut meta = file.gsym_meta_all().to_vec();
    for (meta, symbol) in meta.iter_mut().zip(&borrowed) {
        if !symbol.absolute {
            meta.flags |= GsymMeta::JUST_SYMBOLS_SECTION;
        }
    }
    file.gsym_meta = storage.retain(meta).as_slice();
    Ok(Some(file))
}

#[inline]
pub fn insert<'a, 'p>(
    context: &InputContext<'a>,
    args: &LinkArgs<'_, '_>,
    raw: Vec<RawInput<'a>>,
    positions: &'p [u32],
) -> Result<(Vec<RawInput<'a>>, Cow<'p, [u32]>)> {
    if args.elf.linking.just_symbols.is_empty() {
        return Ok((raw, Cow::Borrowed(positions)));
    }
    insert_donors(context, args, raw, positions)
}

#[cold]
fn insert_donors<'a, 'p>(
    context: &InputContext<'a>,
    args: &LinkArgs<'_, '_>,
    raw: Vec<RawInput<'a>>,
    positions: &'p [u32],
) -> Result<(Vec<RawInput<'a>>, Cow<'p, [u32]>)> {
    let target = raw.iter().find_map(|unit| match unit {
        RawInput::Object(file) => Some((file.e_machine, file.elf32, file.big_endian, file.e_flags)),
        RawInput::Dso(file) => Some((file.e_machine, file.elf32, file.big_endian, file.e_flags)),
        RawInput::Lto(_) | RawInput::Member(_) => None,
    });
    let mut donors = Vec::new();
    for (index, path) in args.elf.linking.just_symbols.iter().enumerate() {
        let at = if args.elf.linking.ld_lld {
            0
        } else {
            args.elf
                .linking
                .just_symbol_positions
                .get(index)
                .and_then(|&position| positions.get(position))
                .map_or(raw.len(), |&position| position as usize)
        };
        if let Some(file) = object(context, path, args.elf.linking.ld_lld, target)? {
            donors.push((at, file));
        }
    }
    donors.sort_by_key(|(at, _)| *at);
    let shifted = positions
        .iter()
        .map(|&at| {
            u32::try_from(at as usize + donors.partition_point(|(donor, _)| *donor <= at as usize))
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut combined = Vec::with_capacity(raw.len() + donors.len());
    let mut donors = donors.into_iter().peekable();
    for (index, unit) in raw.into_iter().map(Some).chain(Some(None)).enumerate() {
        while donors.peek().is_some_and(|(at, _)| *at == index) {
            let (_, donor) = donors.next().unwrap();
            combined.push(RawInput::Object(donor));
        }
        if let Some(unit) = unit {
            combined.push(unit);
        }
    }
    Ok((combined, Cow::Owned(shifted)))
}
