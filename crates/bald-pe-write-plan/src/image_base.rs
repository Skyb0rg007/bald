/// GNU ld's `--enable-auto-image-base` for a 64-bit DLL: a hash of the
/// output name as the command line gave it, in 64 KiB steps above
/// 0x1c0000000 (or `start`, i386's `--enable-auto-image-base=VALUE`), so
/// DLLs built alike rarely ask for the same base.
pub fn auto_image_base(output: &str, i386: bool, start: Option<u64>) -> u64 {
    let mut hash: u64 = 0;
    let mut len: u64 = 0;
    for &c in output.as_bytes() {
        let c = u64::from(c);
        hash = hash.wrapping_add(c + (c << 17));
        hash ^= hash >> 2;
        len += 1;
    }
    hash = hash.wrapping_add(len + (len << 17));
    hash ^= hash >> 2;
    // GNU ld's pe.em and pep.em: the 32-bit range is smaller.
    if i386 {
        start
            .unwrap_or(0x6150_0000)
            .wrapping_add((hash << 16) & 0x0ffc_0000)
    } else {
        start
            .unwrap_or(0x1_c000_0000)
            .wrapping_add((hash << 16) & 0x1_ffff_0000)
    }
}

/// Header-relative names are strong linker definitions, including weak uses.
pub fn is_symbol(name: &[u8]) -> bool {
    matches!(name, b"__ImageBase" | b"___ImageBase" | b"__image_base__")
}

#[cfg(test)]
mod tests {
    #[test]
    fn auto_image_base_matches_gnu_ld() {
        // Bases x86_64-w64-mingw32-ld 2.42 gave these output names.
        assert_eq!(
            super::auto_image_base("nd-ld.dll", false, None),
            0x3_8404_0000
        );
        assert_eq!(
            super::auto_image_base("/tmp/mingw/sub-name.dll", false, None),
            0x3_b4a6_0000
        );
        // i686-w64-mingw32-ld 2.42, without and with a start.
        assert_eq!(super::auto_image_base("a.dll", true, None), 0x6628_0000);
        assert_eq!(
            super::auto_image_base("a.dll", true, Some(0x6000_0000)),
            0x64d8_0000
        );
    }
}
