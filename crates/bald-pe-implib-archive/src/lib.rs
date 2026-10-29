//! The COFF archive container of an import library, as llvm-lib and
//! lld-link /implib lay it out.
use anyhow::{Context, Result, bail};
use bald_error::implementation::integer_context as int_context;

/// A COFF archive as llvm-lib and lld-link /implib write one: the first
/// (big-endian, member order) and second (little-endian, sorted) linker
/// members, the `//` long-name table when the DLL's name does not fit the
/// 16-byte header field, then the members.
pub fn write(
    dll_name: &[u8],
    members: &[Vec<u8>],
    index_symbols: &[(Vec<u8>, usize)],
) -> Result<Vec<u8>> {
    write_named(dll_name, members, &[], index_symbols)
}

/// [`write`], with the members `names` lists (by index) named for
/// themselves rather than for the DLL: object files an import library
/// carries whole, as GNU ld's `--exclude-modules-for-implib` adds them.
pub fn write_named(
    dll_name: &[u8],
    members: &[Vec<u8>],
    names: &[(usize, String)],
    index_symbols: &[(Vec<u8>, usize)],
) -> Result<Vec<u8>> {
    let symbol_count = u32::try_from(index_symbols.len())
        .map_err(|e| int_context(e, "PE import-library symbol count exceeds u32"))?;
    let member_count = u32::try_from(members.len())
        .map_err(|e| int_context(e, "PE import-library member count exceeds u32"))?;
    let mut max_member = 0;
    let names_size = index_symbols
        .iter()
        .try_fold(0usize, |total, (name, member)| {
            max_member = max_member.max(*member);
            total
                .checked_add(name.len() + 1)
                .context("PE import-library index size overflows usize")
        })?;
    let first_size = 4 + 4 * index_symbols.len() + names_size;
    let second = members.len() < usize::from(u16::MAX);
    let second_size = 4 + 4 * members.len() + 4 + 2 * index_symbols.len() + names_size;
    // Every member is named for the DLL, as lld-link's are: GNU ld sorts
    // `.idata$*` contributions by archive member name, and the lookup
    // table's terminator must follow the DLL's imports. A name longer than
    // the header's 15 bytes and its `/` lives in the `//` table instead.
    let mut long_names = Vec::new();
    let mut header_name = |name: &[u8]| {
        if name.len() < 16 {
            [name, b"/"].concat()
        } else {
            let at = format!("/{}", long_names.len());
            long_names.extend_from_slice(name);
            long_names.push(0);
            at.into_bytes()
        }
    };
    let member_name = header_name(dll_name);
    let mut own_names: Vec<(usize, Vec<u8>)> = names
        .iter()
        .map(|(index, name)| (*index, header_name(name.as_bytes())))
        .collect();
    // Encode in input order to preserve the long-name table's offsets. A stable
    // sort then keeps the first override for duplicates while allowing one scan.
    if !members.is_empty() && !own_names.is_sorted_by_key(|(index, _)| *index) {
        own_names.sort_by_key(|(index, _)| *index);
    }
    let padded = |size: usize| 60 + size + (size & 1);
    let mut cursor = 8 + padded(first_size) + if second { padded(second_size) } else { 0 };
    if !long_names.is_empty() {
        cursor += padded(long_names.len());
    }
    let mut member_offsets = Vec::with_capacity(members.len());
    for member in members {
        member_offsets.push(
            u32::try_from(cursor).map_err(|error| {
                int_context(error, "PE import-library member offset exceeds u32")
            })?,
        );
        cursor = cursor
            .checked_add(padded(member.len()))
            .context("PE import-library member range overflows usize")?;
    }
    // One maximum proves both bounds for all valid entries. Invalid offsets
    // still take the old input-order checks before member-number conversion.
    if !index_symbols.is_empty() {
        let member = max_member;
        if member >= member_offsets.len() {
            for &(_, member) in index_symbols {
                let _ = member_offsets[member];
            }
        }
    }
    let mut sorted: Vec<&(Vec<u8>, usize)> = index_symbols.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    // Both payload sizes are already planned. Write into the final archive
    // rather than retaining and copying two complete temporary index buffers.
    let mut out = Vec::with_capacity(cursor);
    out.extend_from_slice(b"!<arch>\n");
    push_header(&mut out, "/", first_size, false)?;
    out.extend_from_slice(&symbol_count.to_be_bytes());
    for &(_, member) in index_symbols {
        out.extend_from_slice(&member_offsets[member].to_be_bytes());
    }
    for (name, _) in index_symbols {
        out.extend_from_slice(name);
        out.push(0);
    }
    push_padding(&mut out, first_size);
    if second {
        push_header(&mut out, "/", second_size, false)?;
        out.extend_from_slice(&member_count.to_le_bytes());
        for offset in &member_offsets {
            out.extend_from_slice(&offset.to_le_bytes());
        }
        out.extend_from_slice(&symbol_count.to_le_bytes());
        for &(_, member) in &sorted {
            // One-based member numbers were validated before allocating output.
            out.extend_from_slice(&((member + 1) as u16).to_le_bytes());
        }
        for (name, _) in &sorted {
            out.extend_from_slice(name);
            out.push(0);
        }
        push_padding(&mut out, second_size);
    }
    if !long_names.is_empty() {
        push_member(&mut out, "//", &long_names, false)?;
    }
    let mut own = 0;
    for (index, member) in members.iter().enumerate() {
        while own_names.get(own).is_some_and(|(named, _)| *named < index) {
            own += 1;
        }
        let name = own_names
            .get(own)
            .filter(|(named, _)| *named == index)
            .map_or(&member_name, |(_, name)| name);
        push_member(&mut out, name, member, true)?;
    }
    debug_assert_eq!(out.len(), cursor);
    Ok(out)
}

fn push_member(out: &mut Vec<u8>, name: impl AsRef<[u8]>, body: &[u8], file: bool) -> Result<()> {
    push_header(out, name, body.len(), file)?;
    out.extend_from_slice(body);
    push_padding(out, body.len());
    Ok(())
}

fn push_padding(out: &mut Vec<u8>, size: usize) {
    if !size.is_multiple_of(2) {
        out.push(b'\n');
    }
}

fn push_header(out: &mut Vec<u8>, name: impl AsRef<[u8]>, size: usize, file: bool) -> Result<()> {
    let mut header = [b' '; 60];
    let name = name.as_ref();
    header[..name.len().min(16)].copy_from_slice(&name[..name.len().min(16)]);
    // Date, user and group 0; an import member's mode 644, as llvm-lib's.
    // The `//` table leaves them blank.
    if name != b"//" {
        header[16] = b'0';
        header[28] = b'0';
        header[34] = b'0';
        let mode: &[u8] = if file { b"644" } else { b"0" };
        header[40..40 + mode.len()].copy_from_slice(mode);
    }
    size_field(&mut header[48..58], size)?;
    header[58] = b'`';
    header[59] = b'\n';
    out.extend_from_slice(&header);
    Ok(())
}

fn size_field(field: &mut [u8], mut size: usize) -> Result<()> {
    let mut digits = [0; 10];
    let mut start = digits.len();
    loop {
        if start == 0 {
            bail!("PE import-library member exceeds the archive size field");
        }
        start -= 1;
        digits[start] = b'0' + (size % 10) as u8;
        size /= 10;
        if size == 0 {
            break;
        }
    }
    field[..digits.len() - start].copy_from_slice(&digits[start..]);
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn decimal_sizes_match_archive_text_at_digit_boundaries() {
        let mut sizes = vec![0, usize::MAX];
        let mut power = 1usize;
        while let Some(next) = power.checked_mul(10) {
            sizes.extend([power - 1, power, power + 1]);
            power = next;
        }
        sizes.extend([power - 1, power, power + 1]);
        for size in sizes {
            let mut field = [b' '; 10];
            let result = super::size_field(&mut field, size);
            let expected = size.to_string();
            if expected.len() > field.len() {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    "PE import-library member exceeds the archive size field"
                );
                assert_eq!(field, [b' '; 10]);
            } else {
                result.unwrap();
                assert_eq!(field.as_slice(), format!("{size:<10}").as_bytes());
            }
        }
    }
}
