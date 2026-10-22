//! A patch that changes the image's section table (a re-placing patch's
//! `.reloc` grows, shrinks or goes) refreshes the PDB's copies of it, as a
//! full link writes them: the section-header stream, the DBI section map
//! and the `* Linker *` module's `S_SECTION` records.
use anyhow::{Context, Result, ensure};
use bald_codeview_types::{u16_at, u32_at};

/// A patch's section headers and their resolved output-model names. PE long
/// names are string-table offsets, which cannot be resolved from headers alone.
#[derive(Clone, Copy)]
pub struct Sections<'a> {
    pub headers: &'a [u8],
    pub names: &'a [(u16, &'a [u8])],
}

/// Replace the DBI's section map with one for `headers`, the image's
/// 40-byte section headers. Returns the section-header stream, if the PDB
/// has one.
pub fn replace_section_map(dbi: &mut Vec<u8>, headers: &[u8]) -> Result<Option<usize>> {
    let start = 64 + u32_at(dbi, 24)? as usize + u32_at(dbi, 28)? as usize;
    let end = start + u32_at(dbi, 32)? as usize;
    ensure!(dbi.len() >= end, "truncated DBI section map");
    let map = bald_pdb_sections::sections::map(headers)?;
    let len = u32::try_from(map.len())?;
    dbi.splice(start..end, map);
    dbi[32..36].copy_from_slice(&len.to_le_bytes());
    // The optional debug header follows the module, contribution, map,
    // file, type-server and EC substreams; its sixth entry is the stream.
    let mut debug = 64;
    for at in [24, 28, 32, 36, 40, 52] {
        debug += u32_at(dbi, at)? as usize;
    }
    if u32_at(dbi, 48)? < 12 {
        return Ok(None);
    }
    let stream = u16_at(dbi, debug + 10)?;
    Ok((stream != u16::MAX).then_some(usize::from(stream)))
}

/// The `* Linker *` module stream with its `S_SECTION` records taken from
/// `headers`, dropping those for sections the image no longer has, and
/// its new symbol size.
pub fn refresh_linker_sections(
    stream: &[u8],
    symbols_size: usize,
    sections: Sections<'_>,
) -> Result<(Vec<u8>, u32)> {
    let headers = sections.headers;
    let symbols = stream
        .get(4..symbols_size)
        .context("truncated linker module")?;
    let mut out = stream[..4].to_vec();
    let (mut at, mut seen) = (0, 0);
    while at < symbols.len() {
        let len = usize::from(u16_at(symbols, at)?) + 2;
        let record = symbols
            .get(at..at + len)
            .context("truncated linker symbol")?;
        at += len;
        if u16_at(record, 2)? != 0x1136 {
            out.extend_from_slice(record);
            continue;
        }
        let number = usize::from(u16_at(record, 4)?);
        ensure!(number == seen + 1 && len >= 20, "unexpected S_SECTION");
        seen = number;
        let Some(header) = headers.get((number - 1) * 40..number * 40) else {
            continue;
        };
        let start = out.len();
        out.extend_from_slice(record);
        // Its RVA, length and characteristics.
        for (to, from) in [(8, 12), (12, 8), (16, 36)] {
            out[start + to..start + to + 4].copy_from_slice(&header[from..from + 4]);
        }
    }
    for record in added_sections(sections, seen)? {
        out.extend_from_slice(&record);
    }
    let size = u32::try_from(out.len())?;
    out.extend_from_slice(&stream[symbols_size..]);
    Ok((out, size))
}

/// Standard linker symbols for newly appended output sections.
pub fn added_sections(sections: Sections<'_>, seen: usize) -> Result<Vec<Vec<u8>>> {
    let headers = sections.headers;
    ensure!(
        headers.len().is_multiple_of(40),
        "partial PE section header"
    );
    headers
        .as_chunks::<40>()
        .0
        .iter()
        .enumerate()
        .skip(seen)
        .map(|(index, header)| {
            let mut record = Vec::new();
            let number = u16::try_from(index + 1)?;
            let raw = &header[..header[..8].iter().position(|&byte| byte == 0).unwrap_or(8)];
            let name = if raw.starts_with(b"/") {
                sections
                    .names
                    .iter()
                    .find(|(section, _)| *section == number)
                    .map(|(_, name)| *name)
                    .context("missing resolved PE section name")?
            } else {
                raw
            };
            bald_pdb_linker::section_record(
                &mut record,
                number,
                u32_at(header, 12)?,
                u32_at(header, 8)?,
                u32_at(header, 36)?,
                name,
            )?;
            Ok(record)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn appended_long_section_names_use_the_resolved_output_name() {
        let mut header = [0; 40];
        header[..2].copy_from_slice(b"/4");
        let names = [(1, b".debug_long_output_name".as_slice())];
        let sections = super::Sections {
            headers: &header,
            names: &names,
        };
        let records = super::added_sections(sections, 0).unwrap();
        assert_eq!(&records[0][20..20 + names[0].1.len()], names[0].1);
        assert_eq!(records[0][20 + names[0].1.len()], 0);
        // Compare the appended record with the cold writer resolving /4
        // through a real COFF string table in an image.
        let mut image = vec![0u8; 0x80];
        image[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        image[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
        image[0x4c..0x50].copy_from_slice(&0x80u32.to_le_bytes());
        image[0x58..0x80].copy_from_slice(&header);
        image.extend_from_slice(&((names[0].1.len() + 5) as u32).to_le_bytes());
        image.extend_from_slice(names[0].1);
        image.push(0);
        let env = bald_pdb_linker::Environment {
            cwd: "",
            exe: "",
            pdb: "",
            command: "",
        };
        let cold = bald_pdb_linker::symbols(0x8664, &env, &image, &[]).unwrap();
        assert!(cold.ends_with(&records[0]));
        assert!(
            super::added_sections(
                super::Sections {
                    headers: &header,
                    names: &[]
                },
                0
            )
            .is_err()
        );
        let (stream, size) = super::refresh_linker_sections(&[4, 0, 0, 0], 4, sections).unwrap();
        assert_eq!(&stream[4..], records[0]);
        assert_eq!(size as usize, stream.len());
    }

    #[test]
    fn linker_sections_follow_the_headers() {
        let section = |number: u16, rva: u32| {
            let mut record = vec![0u8; 4];
            record[2..4].copy_from_slice(&0x1136u16.to_le_bytes());
            record.extend_from_slice(&number.to_le_bytes());
            record.extend_from_slice(&[12, 0]);
            for value in [rva, 0x10, 0x4000_0040] {
                record.extend_from_slice(&value.to_le_bytes());
            }
            record.extend_from_slice(b".x\0\0");
            let len = (record.len() - 2) as u16;
            record[..2].copy_from_slice(&len.to_le_bytes());
            record
        };
        let mut stream = vec![4, 0, 0, 0];
        stream.extend(section(1, 0x1000));
        stream.extend(section(2, 0x2000));
        let symbols = stream.len();
        stream.extend([0; 4]);
        let mut header = [0u8; 40];
        header[8..12].copy_from_slice(&0x20u32.to_le_bytes());
        header[12..16].copy_from_slice(&0x1000u32.to_le_bytes());
        header[36..40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        let (out, size) = super::refresh_linker_sections(
            &stream,
            symbols,
            super::Sections {
                headers: &header,
                names: &[],
            },
        )
        .unwrap();
        assert_eq!(size as usize, 4 + 24);
        assert_eq!(
            &out[12..24],
            &header[12..16]
                .iter()
                .chain(&header[8..12])
                .chain(&header[36..40])
                .copied()
                .collect::<Vec<_>>()[..]
        );
        assert_eq!(out.len(), size as usize + 4);
        let (grown, size) = super::refresh_linker_sections(
            &stream,
            symbols,
            super::Sections {
                headers: &[header; 3].concat(),
                names: &[],
            },
        )
        .unwrap();
        assert_eq!(size as usize, 4 + 3 * 24);
        assert_eq!(u16::from_le_bytes(grown[56..58].try_into().unwrap()), 3);
    }
}
