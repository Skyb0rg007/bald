/// GNU ld's `--enable-auto-image-base` for a 64-bit DLL: a hash of the
/// output name as the command line gave it, in 64 KiB steps above
/// 0x1c0000000, so DLLs built alike rarely ask for the same base.
pub fn auto_image_base(output: &str, i386: bool) -> u64 {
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
        0x6150_0000 + ((hash << 16) & 0x0ffc_0000)
    } else {
        0x1_c000_0000 + ((hash << 16) & 0x1_ffff_0000)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn auto_image_base_matches_gnu_ld() {
        // Bases x86_64-w64-mingw32-ld 2.42 gave these output names.
        assert_eq!(super::auto_image_base("nd-ld.dll", false), 0x3_8404_0000);
        assert_eq!(
            super::auto_image_base("/tmp/mingw/sub-name.dll", false),
            0x3_b4a6_0000
        );
    }
}
