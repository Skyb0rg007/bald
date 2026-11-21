//! GNU zero-addend auto-imports without a CRT pseudo-relocator. Each pointer
//! becomes an extra IAT entry, filled by the Windows loader from its own ILT.
use anyhow::{Context, Result, ensure};
use bald_error::implementation::integer_context as int_context;
use bald_pe_image_layout::symbols::{ImportAddresses, Symbols};
use bald_pe_write_prepare::Prepared;
use bald_pe_write_types::OutputSectionId;

#[derive(Default)]
pub struct Plan<'a> {
    entries: Vec<(&'a [u8], OutputSectionId, u64)>,
    table: Option<(OutputSectionId, u64, u64)>,
}

impl<'a> Plan<'a> {
    pub fn push(&mut self, name: &'a [u8], section: OutputSectionId, offset: u64) {
        self.entries.push((name, section, offset));
    }

    pub(crate) fn used(&self) -> bool {
        !self.entries.is_empty()
    }

    /// The Windows loader writes these singleton IATs outside the ordinary
    /// IAT directory. Apply their permissions after GNU's canonical section
    /// flags, and protect the final destination of any explicit section merge.
    pub fn writable_sections(&self, prepared: &mut Prepared<'_>) {
        for &(_, mut section, _) in &self.entries {
            while let Some(Some(merged)) = prepared.merged.get(section.index()) {
                section = merged.target;
            }
            prepared.outsecs[section.index()].chars |= 0x8000_0000;
        }
    }

    pub fn reserve(&mut self, prepared: &mut Prepared<'_>) -> Result<()> {
        if !self.used() {
            return Ok(());
        }
        let original = prepared.traditional_import.map_or(prepared.idata_plan.dir_size, |i| i.dir_size);
        ensure!(original >= 20, "invalid auto-import directory size");
        let count = self.entries.len() as u64;
        let width = if prepared.i386 { 4 } else { 8 };
        let lookup = count
            .checked_mul(20)
            .and_then(|n| original.checked_add(n))
            .and_then(|n| n.checked_add(width - 1))
            .map(|n| n & !(width - 1))
            .context("auto-import directory overflow")?;
        let size = count
            .checked_mul(2 * width)
            .and_then(|n| lookup.checked_add(n))
            .and_then(|n| n.checked_add(width - 1))
            .context("auto-import directory overflow")?;
        let (out, offset) = bald_pe_write_prepare::reserve_rdata(prepared, size)?;
        let offset = offset.checked_add(width - 1).context("auto-import alignment overflow")? & !(width - 1);
        prepared.outsecs[out.index()].align = prepared.outsecs[out.index()].align.max(width);
        self.table = Some((out, offset, size));
        Ok(())
    }

    pub fn write(
        &self,
        file: &mut [u8],
        prepared: &Prepared<'_>,
        symbols: &Symbols<'_>,
        imports: &ImportAddresses,
        original: [u64; 4],
    ) -> Result<[u64; 4]> {
        let Some((section, offset, _)) = self.table else {
            return Ok(original);
        };
        let width = if prepared.i386 { 4usize } else { 8 };
        let file_offset = |rva: u64| -> Result<usize> {
            let section = prepared
                .outsecs
                .iter()
                .find(|s| s.has_raw && rva >= s.rva && rva - s.rva < s.size)
                .context("auto-import RVA outside initialized sections")?;
            usize::try_from(section.file_off + rva - section.rva)
                .map_err(|e| int_context(e, "auto-import file offset overflow"))
        };
        let start = file_offset(original[0])?;
        let size = usize::try_from(original[1])?;
        let directory = file
            .get(start..start.checked_add(size).context("import directory overflow")?)
            .context("truncated import directory")?;
        // GNU's directory span can include the ILT, IAT and strings. Its
        // terminator, not the end of that span, ends the descriptor array.
        let null = directory
            .as_chunks::<20>()
            .0
            .iter()
            .position(|descriptor| descriptor.iter().all(|&byte| byte == 0))
            .context("auto-import directory has no null descriptor")?;
        let size = (null + 1) * 20;
        let descriptors = directory[..size].to_vec();
        let mut fixes = Vec::with_capacity(self.entries.len());
        for &(name, out, offset) in &self.entries {
            let indirect = [b"__imp_".as_slice(), name].concat();
            let slot = symbols
                .definitions
                .get(indirect.as_slice())
                .map(|d| d.rva)
                .or_else(|| imports.slots.get(name).copied())
                .context("auto-import has no IAT slot")?;
            let mut found = None;
            for descriptor in descriptors.as_chunks::<20>().0 {
                let lookup = u32::from_le_bytes(descriptor[..4].try_into().unwrap()) as u64;
                let iat = u32::from_le_bytes(descriptor[16..20].try_into().unwrap()) as u64;
                if lookup == 0 || slot < iat || !(slot - iat).is_multiple_of(width as u64) {
                    continue;
                }
                let lookup_at = file_offset(lookup)?;
                let index = usize::try_from((slot - iat) / width as u64)?;
                // An earlier descriptor's IAT cannot claim a later one's slot.
                let mut entry = None;
                for i in 0..=index {
                    let at =
                        lookup_at.checked_add(i.checked_mul(width).context("ILT overflow")?).context("ILT overflow")?;
                    let mut value = [0u8; 8];
                    value[..width].copy_from_slice(file.get(at..at + width).context("truncated auto-import ILT")?);
                    if value == [0; 8] {
                        break;
                    }
                    if i == index {
                        entry = Some(value);
                    }
                }
                if let Some(entry) = entry {
                    found = Some((descriptor[12..16].to_vec(), entry));
                    break;
                }
            }
            let (dll, entry) = found.context("auto-import slot has no import descriptor")?;
            fixes.push((dll, entry, prepared.outsecs[out.index()].rva + offset));
        }
        let output = &prepared.outsecs[section.index()];
        let table_rva = output.rva + offset;
        let table_at = usize::try_from(output.file_off + offset)?;
        let directory_size = size + self.entries.len() * 20;
        let lookup_offset =
            directory_size.checked_add(width - 1).context("auto-import directory overflow")? & !(width - 1);
        file[table_at..table_at + size - 20].copy_from_slice(&descriptors[..size - 20]);
        // Reserved output can be trap-filled when readonly data joins code.
        // Explicitly initialize the loader's null and reserved descriptor fields.
        file[table_at + directory_size - 20..table_at + directory_size].fill(0);
        for (i, (dll, entry, site)) in fixes.into_iter().enumerate() {
            let at = table_at + size - 20 + i * 20;
            file[at..at + 20].fill(0);
            let ilt = table_at + lookup_offset + i * width * 2;
            let ilt_rva = table_rva + lookup_offset as u64 + i as u64 * width as u64 * 2;
            file[at..at + 4].copy_from_slice(&u32::try_from(ilt_rva)?.to_le_bytes());
            file[at + 12..at + 16].copy_from_slice(&dll);
            file[at + 16..at + 20].copy_from_slice(&u32::try_from(site)?.to_le_bytes());
            file[ilt..ilt + width * 2].fill(0);
            file[ilt..ilt + width].copy_from_slice(&entry[..width]);
        }
        Ok([table_rva, directory_size as u64, original[2], original[3]])
    }
}
