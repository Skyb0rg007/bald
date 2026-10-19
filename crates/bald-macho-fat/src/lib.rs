//! Mach-O universal-file slice selection.

use anyhow::{Context, Result, bail};
#[cfg(test)]
use bald_macho_types::MH_MAGIC_64;
use bald_macho_types::{
    CPU_SUBTYPE_ARM64_ALL, CPU_SUBTYPE_X86_64_ALL, CPU_TYPE_ARM64, CPU_TYPE_X86_64,
};

pub const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_MAGIC_64: u32 = 0xcafe_babf;
/// Capability bits (pointer auth, etc.) — not part of a subtype's identity.
const CPU_SUBTYPE_MASK: i32 = 0xff00_0000u32 as i32;

fn be32(data: &[u8], off: usize) -> Result<u32> {
    bald_binary_read::read_u32_be(data, off)
        .with_context(|| format!("truncated universal header at {off:#x}"))
}

fn be64(data: &[u8], off: usize) -> Result<u64> {
    bald_binary_read::read_u64_be(data, off)
        .with_context(|| format!("truncated universal header at {off:#x}"))
}

/// Does this begin with a universal-file magic?
///
/// 0xcafebabe is also the magic of a Java class file, which is why this is a
/// hint and not a verdict: everything `fat_slice` reads afterwards is
/// bounds-checked, so a misidentified file produces an error naming the file
/// rather than a panic or a wrong slice.
pub fn is_fat(data: &[u8]) -> bool {
    data.len() >= 8
        && matches!(
            bald_binary_read::read_u32_be(data, 0),
            Some(FAT_MAGIC | FAT_MAGIC_64)
        )
}

fn cputype_name(ct: i32) -> String {
    match ct {
        CPU_TYPE_ARM64 => "arm64".to_string(),
        CPU_TYPE_X86_64 => "x86_64".to_string(),
        other => format!("cputype {other}"),
    }
}

/// The slice of a universal file built for `cputype`.
///
/// Where several slices share a cputype (arm64 and arm64e; x86_64 and the
/// Haswell x86_64h), the baseline subtype wins — arm64e is a different ABI,
/// and x86_64h assumes instructions the baseline target may not have. Any
/// other matching slice is taken only if the baseline one is absent.
pub fn fat_slice<'a>(name: &str, data: &'a [u8], cputype: i32) -> Result<&'a [u8]> {
    fat_slice_for(name, data, cputype, None)
}

/// `fat_slice`, preferring the `cpusubtype` slice over the baseline one when
/// the link targets a non-baseline ABI: an arm64e link takes an archive's
/// arm64e objects, falling back to arm64 only if the file has none.
pub fn fat_slice_for<'a>(
    name: &str,
    data: &'a [u8],
    cputype: i32,
    cpusubtype: Option<i32>,
) -> Result<&'a [u8]> {
    let is64 = match be32(data, 0)? {
        FAT_MAGIC => false,
        FAT_MAGIC_64 => true,
        _ => bail!("{name}: invalid universal-file magic"),
    };
    let nfat = be32(data, 4)? as usize;
    // A real universal file holds a handful of slices. The cap stops a corrupt
    // (or merely misidentified) header from spinning a huge loop before the
    // per-entry bounds checks below reject it.
    if nfat > 64 {
        bail!("{name}: not a usable universal file ({nfat} slices claimed)");
    }
    let esize = if is64 { 32 } else { 20 };
    let index_end = 8 + nfat * esize;
    data.get(..index_end)
        .with_context(|| format!("{name}: truncated universal architecture table"))?;
    let want_sub = match (cpusubtype, cputype) {
        (Some(sub), _) => sub & !CPU_SUBTYPE_MASK,
        (None, CPU_TYPE_ARM64) => CPU_SUBTYPE_ARM64_ALL,
        (None, CPU_TYPE_X86_64) => CPU_SUBTYPE_X86_64_ALL,
        (None, _) => 0,
    };
    let mut present: Vec<String> = Vec::new();
    let mut fallback: Option<&'a [u8]> = None;
    for i in 0..nfat {
        let e = 8 + i * esize;
        let ct = be32(data, e)? as i32;
        let sub = be32(data, e + 4)? as i32;
        let (off, size) = if is64 {
            (be64(data, e + 8)? as usize, be64(data, e + 16)? as usize)
        } else {
            (be32(data, e + 8)? as usize, be32(data, e + 12)? as usize)
        };
        present.push(cputype_name(ct));
        if ct != cputype {
            continue;
        }
        if off < index_end || size == 0 {
            bail!("{name}: universal slice overlaps its index or is empty");
        }
        let end = bald_binary_read::array_end(data, off, size, 1)
            .with_context(|| "truncated universal slice")?;
        let slice = &data[off..end];
        if sub & !CPU_SUBTYPE_MASK == want_sub {
            return Ok(slice);
        }
        fallback.get_or_insert(slice);
    }
    fallback.with_context(|| {
        format!(
            "{name}: universal file has no {} slice (has {})",
            cputype_name(cputype),
            if present.is_empty() {
                "none".to_string()
            } else {
                present.join(", ")
            }
        )
    })
}

#[cfg(test)]
mod fat_tests {
    use super::*;

    const CPU_SUBTYPE_ARM64E: i32 = 2;
    const CPU_SUBTYPE_X86_64_H: i32 = 8;

    /// Assemble a universal file from (cputype, cpusubtype, payload) slices.
    fn fat(magic64: bool, slices: &[(i32, i32, &[u8])]) -> Vec<u8> {
        let magic = if magic64 { FAT_MAGIC_64 } else { FAT_MAGIC };
        let mut out = Vec::new();
        out.extend_from_slice(&magic.to_be_bytes());
        out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
        // Payloads start past any index this builder produces.
        let mut off = 0x1000usize;
        let mut placed = Vec::new();
        for (ct, sub, data) in slices {
            out.extend_from_slice(&ct.to_be_bytes());
            out.extend_from_slice(&sub.to_be_bytes());
            if magic64 {
                out.extend_from_slice(&(off as u64).to_be_bytes());
                out.extend_from_slice(&(data.len() as u64).to_be_bytes());
                out.extend_from_slice(&14u32.to_be_bytes()); // align
                out.extend_from_slice(&0u32.to_be_bytes()); // reserved
            } else {
                out.extend_from_slice(&(off as u32).to_be_bytes());
                out.extend_from_slice(&(data.len() as u32).to_be_bytes());
                out.extend_from_slice(&14u32.to_be_bytes()); // align
            }
            placed.push((off, *data));
            off += data.len();
        }
        out.resize(off, 0);
        for (o, d) in placed {
            out[o..o + d.len()].copy_from_slice(d);
        }
        out
    }

    #[test]
    fn universal_slice_is_chosen_by_cputype_not_by_position() {
        let f = fat(
            false,
            &[
                (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, b"intel"),
                (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, b"apple"),
            ],
        );
        assert!(is_fat(&f));
        assert_eq!(fat_slice("u", &f, CPU_TYPE_ARM64).unwrap(), b"apple");
        assert_eq!(fat_slice("u", &f, CPU_TYPE_X86_64).unwrap(), b"intel");
    }

    #[test]
    fn universal_slice_prefers_the_baseline_subtype_in_either_order() {
        // arm64e is a different ABI and x86_64h assumes Haswell: picking one
        // because it came first in the index would be silently wrong, so the
        // order must not matter. libclang_rt.osx.a ships both pairs.
        let pac = (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, &b"pac"[..]);
        let base = (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &b"base"[..]);
        let e_first = fat(false, &[pac, base]);
        let base_first = fat(false, &[base, pac]);
        assert_eq!(fat_slice("u", &e_first, CPU_TYPE_ARM64).unwrap(), b"base");
        assert_eq!(
            fat_slice("u", &base_first, CPU_TYPE_ARM64).unwrap(),
            b"base"
        );
        let f = fat(
            false,
            &[
                (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_H, &b"haswell"[..]),
                (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &b"base"[..]),
            ],
        );
        assert_eq!(fat_slice("u", &f, CPU_TYPE_X86_64).unwrap(), b"base");
    }

    #[test]
    fn a_non_baseline_target_prefers_its_own_slice() {
        let pac = (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, &b"pac"[..]);
        let base = (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &b"base"[..]);
        let both = fat(false, &[base, pac]);
        let arm64e = Some(CPU_SUBTYPE_ARM64E);
        assert_eq!(
            fat_slice_for("u", &both, CPU_TYPE_ARM64, arm64e).unwrap(),
            b"pac"
        );
        let only_base = fat(false, &[base]);
        assert_eq!(
            fat_slice_for("u", &only_base, CPU_TYPE_ARM64, arm64e).unwrap(),
            b"base"
        );
    }

    #[test]
    fn universal_slice_falls_back_to_a_nonbaseline_subtype() {
        // Only arm64e present: taking it beats refusing to link.
        let f = fat(false, &[(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, &b"pac"[..])]);
        assert_eq!(fat_slice("u", &f, CPU_TYPE_ARM64).unwrap(), b"pac");
    }

    #[test]
    fn universal_slice_reads_the_64_bit_index_form() {
        let f = fat(
            true,
            &[
                (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &b"intel"[..]),
                (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &b"apple"[..]),
            ],
        );
        assert!(is_fat(&f));
        assert_eq!(fat_slice("u", &f, CPU_TYPE_ARM64).unwrap(), b"apple");
    }

    #[test]
    fn universal_file_without_the_target_arch_names_what_it_has() {
        let f = fat(
            false,
            &[(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &b"intel"[..])],
        );
        let e = fat_slice("lib.a", &f, CPU_TYPE_ARM64)
            .unwrap_err()
            .to_string();
        // The message must say what is missing AND what the file holds.
        assert!(
            e.contains("lib.a") && e.contains("arm64") && e.contains("x86_64"),
            "{e}"
        );
    }

    /// A slice starts wherever the index says — including at an ODD offset,
    /// so nothing downstream may assume the header is 4-byte aligned.
    #[test]
    fn a_slice_at_an_odd_offset_is_read_not_panicked_on() {
        let f = bald_test_support_codecs::fixtures::odd_macho_object();

        let s = fat_slice("odd.a", &f, CPU_TYPE_ARM64).unwrap();
        // If this were even, the test would prove nothing.
        assert_eq!(
            s.as_ptr() as usize % 4,
            1,
            "the slice must actually be misaligned"
        );
        assert_eq!(&s[..4], &MH_MAGIC_64.to_le_bytes());
    }

    /// A malformed universal header must error, never panic: these files come
    /// off the command line, and this crate is fuzzed.
    #[test]
    fn a_lying_universal_header_errors_instead_of_panicking() {
        // Slice offset/size past the end of the file.
        let mut f = fat(
            false,
            &[(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &b"apple"[..])],
        );
        f[8 + 8..8 + 12].copy_from_slice(&0xffff_0000u32.to_be_bytes());
        assert!(fat_slice("u", &f, CPU_TYPE_ARM64).is_err());

        // An index claiming more slices than any real file has.
        let mut f = fat(
            false,
            &[(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &b"apple"[..])],
        );
        f[4..8].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
        assert!(fat_slice("u", &f, CPU_TYPE_ARM64).is_err());

        // Truncated to the magic alone, and to nothing.
        assert!(fat_slice("u", &FAT_MAGIC.to_be_bytes(), CPU_TYPE_ARM64).is_err());
        assert!(fat_slice("u", &[], CPU_TYPE_ARM64).is_err());

        // 0xcafebabe is also a Java class file's magic. It must be rejected,
        // not mistaken for a slice index.
        let mut java = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52];
        java.extend_from_slice(&[0u8; 64]);
        assert!(fat_slice("Foo.class", &java, CPU_TYPE_ARM64).is_err());
    }
    #[test]
    fn selection_does_not_hide_a_truncated_architecture_table() {
        let mut image = fat(false, &[(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, b"apple")]);
        image[4..8].copy_from_slice(&64u32.to_be_bytes());
        image.truncate(28);
        image[16..20].copy_from_slice(&0u32.to_be_bytes());
        assert!(fat_slice("short-index", &image, CPU_TYPE_ARM64).is_err());
    }

    #[test]
    fn invalid_magic_is_rejected_even_with_a_matching_architecture() {
        let mut image = fat(false, &[(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, b"apple")]);
        image[..4].fill(0);
        assert!(fat_slice("bad-magic", &image, CPU_TYPE_ARM64).is_err());
    }

    #[test]
    fn slices_cannot_overlap_the_universal_header_or_index() {
        for offset in [0u32, 8, 27] {
            let mut image = fat(false, &[(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, b"apple")]);
            image[16..20].copy_from_slice(&offset.to_be_bytes());
            assert!(fat_slice("overlap", &image, CPU_TYPE_ARM64).is_err());
        }
    }

    #[test]
    fn an_empty_slice_is_not_a_usable_architecture() {
        let image = fat(true, &[(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, b"")]);
        assert!(fat_slice("empty", &image, CPU_TYPE_ARM64).is_err());
    }
}
