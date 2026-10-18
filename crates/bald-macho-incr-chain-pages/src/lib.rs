//! Existing chain-page geometry and first fixups in previously empty segments.
use bald_binary_read::{read_u16_le, read_u32_le, read_u64_le};
use bald_macho_chain_encoding::{
    DYLD_CHAINED_PTR_64_OFFSET, DYLD_CHAINED_PTR_ARM64E_USERLAND, DYLD_CHAINED_PTR_START_MULTI,
    DYLD_CHAINED_PTR_START_NONE,
};
use bald_macho_incr_image::image::OutputImage;
mod grow;

pub struct SegmentStarts {
    pub offset: u64,
    pub page_size: u64,
    pub page_count: usize,
    pub starts: usize,
    pub arm64e: bool,
    end: usize,
    root: usize,
    shift: u32,
}

#[inline]
pub fn page_of(segments: &[SegmentStarts], base: u64, address: u64) -> Option<(usize, u64)> {
    let offset = address.checked_sub(base)?;
    segments.iter().enumerate().find_map(|(index, segment)| {
        let page = offset.checked_sub(segment.offset)? >> segment.shift;
        (page < segment.page_count as u64).then_some((index, page))
    })
}

pub fn prepare(
    blob: &mut Vec<u8>,
    image: &OutputImage,
    addresses: impl Iterator<Item = u64>,
) -> Result<Vec<SegmentStarts>, String> {
    let segments = parse(blob, image)?;
    let mut required = vec![0u16; image.segments.len()];
    let mut shifts = vec![image.arch.page().trailing_zeros(); image.segments.len()];
    for segment in &segments {
        required[segment.root] = segment.page_count as u16;
        shifts[segment.root] = segment.shift;
    }
    let old_counts = required.clone();
    let mut previous = None;
    for address in addresses {
        let (index, start, end) = match previous {
            Some((index, start, end)) if start <= address && address < end => (index, start, end),
            _ => image
                .segments
                .iter()
                .enumerate()
                .find_map(|(index, segment)| {
                    let end = segment.vmaddr.checked_add(segment.filesize)?;
                    (segment.vmaddr <= address && address < end).then_some((
                        index,
                        segment.vmaddr,
                        end,
                    ))
                })
                .ok_or("new fixup is outside the file-backed image")?,
        };
        previous = Some((index, start, end));
        let pages = ((address - start) >> shifts[index]) + 1;
        required[index] =
            required[index].max(u16::try_from(pages).map_err(|_| "too many chained pages")?);
    }
    if required == old_counts {
        return Ok(segments);
    }
    let subtype = read_u32_le(&image.head, 8).ok_or("missing Mach-O subtype")? & 0x00ff_ffff;
    let arm64e = read_u32_le(&image.head, 4) == Some(bald_macho_types::CPU_TYPE_ARM64 as u32)
        && subtype == bald_macho_types::CPU_SUBTYPE_ARM64E as u32;
    for (index, pages) in required.into_iter().enumerate() {
        if pages > old_counts[index] {
            let old = segments.iter().find(|segment| segment.root == index);
            grow::grow(
                blob,
                index,
                pages,
                image.segments[index]
                    .vmaddr
                    .checked_sub(image.base())
                    .ok_or("fixup is before image base")?,
                old.map_or(image.arch.page(), |segment| segment.page_size),
                old.map_or(arm64e, |segment| segment.arm64e),
            )?;
        }
    }
    parse(blob, image)
}

fn parse(blob: &[u8], image: &OutputImage) -> Result<Vec<SegmentStarts>, String> {
    let starts = read_u32_le(blob, 4).ok_or("bad chained starts")? as usize;
    let imports = read_u32_le(blob, 8).ok_or("bad chained imports")? as usize;
    let symbols = read_u32_le(blob, 12).ok_or("bad chained symbols")? as usize;
    let count = read_u32_le(blob, starts).ok_or("bad chained segment count")? as usize;
    let root_end = starts
        .checked_add(4)
        .and_then(|at| count.checked_mul(4)?.checked_add(at))
        .ok_or("chained segment index overflows")?;
    if count != image.segments.len()
        || root_end > imports
        || imports > symbols
        || symbols > blob.len()
    {
        return Err("chained segment index does not describe the image".into());
    }
    let mut segments = Vec::new();
    for index in 0..count {
        let info = read_u32_le(blob, starts + 4 + index * 4).ok_or("bad chained segment")? as usize;
        if info == 0 {
            continue;
        }
        let at = starts
            .checked_add(info)
            .ok_or("chained segment offset overflows")?;
        let size = read_u32_le(blob, at).ok_or("bad chained segment")? as usize;
        let page_size = u64::from(read_u16_le(blob, at + 4).ok_or("bad chained page size")?);
        let pages = usize::from(read_u16_le(blob, at + 20).ok_or("bad chained page count")?);
        if at < root_end
            || at.checked_add(size).is_none_or(|end| end > imports)
            || size < 22 + pages * 2
            || !page_size.is_power_of_two()
        {
            return Err("invalid chained segment geometry".into());
        }
        let arm64e = match read_u16_le(blob, at + 6) {
            Some(DYLD_CHAINED_PTR_64_OFFSET) => false,
            Some(DYLD_CHAINED_PTR_ARM64E_USERLAND) => true,
            _ => return Err("unsupported chained pointer format".into()),
        };
        segments.push(SegmentStarts {
            offset: read_u64_le(blob, at + 8).ok_or("bad chained segment offset")?,
            page_size,
            page_count: pages,
            starts: at + 22,
            arm64e,
            end: at + size,
            root: index,
            shift: page_size.trailing_zeros(),
        });
    }
    let mut spans: Vec<_> = segments
        .iter()
        .map(|segment| (segment.starts - 22, segment.end))
        .collect();
    spans.sort_unstable();
    if spans.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err("chained segment records overlap".into());
    }
    Ok(segments)
}

pub struct PageChains<'a> {
    blob: &'a [u8],
    single: Option<u16>,
    overflow: Option<usize>,
    end: usize,
}
impl Iterator for PageChains<'_> {
    type Item = Result<u16, String>;
    fn next(&mut self) -> Option<Self::Item> {
        if let Some(start) = self.single.take() {
            return Some(Ok(start));
        }
        let at = self.overflow.take()?;
        if at.checked_add(2).is_none_or(|end| end > self.end) {
            return Some(Err("unterminated chained page overflow list".into()));
        }
        let Some(word) = read_u16_le(self.blob, at) else {
            return Some(Err("bad chained page overflow".into()));
        };
        if word & DYLD_CHAINED_PTR_START_MULTI == 0 {
            self.overflow = Some(at + 2);
        }
        Some(Ok(word & !DYLD_CHAINED_PTR_START_MULTI))
    }
}
impl SegmentStarts {
    /// Common single-chain pages allocate nothing. Overflow indexes are relative
    /// to page_start[0], and their high bit marks the last overflow entry.
    pub fn chains<'a>(&self, blob: &'a [u8], page: u64) -> Result<PageChains<'a>, String> {
        let page = usize::try_from(page).map_err(|_| "chain page index exceeds usize")?;
        if page >= self.page_count {
            return Err("chain page is outside its segment".into());
        }
        let value = read_u16_le(blob, self.starts + page * 2).ok_or("bad chained page start")?;
        let mut result = PageChains {
            blob,
            single: None,
            overflow: None,
            end: self.end,
        };
        if value == DYLD_CHAINED_PTR_START_NONE {
            return Ok(result);
        }
        if value & DYLD_CHAINED_PTR_START_MULTI == 0 {
            result.single = Some(value);
        } else {
            let index = usize::from(value & !DYLD_CHAINED_PTR_START_MULTI);
            if index < self.page_count {
                return Err("chain overflow index overlaps page starts".into());
            }
            result.overflow = Some(self.starts + index * 2);
        }
        Ok(result)
    }
}

#[cfg(test)]
#[path = "../tests/unit/chains.rs"]
mod tests;
