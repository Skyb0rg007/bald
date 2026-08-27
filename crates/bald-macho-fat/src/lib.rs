//! Mach-O universal-file slice selection.

use anyhow::{Context, Result, bail};
use bald_macho::{CPU_SUBTYPE_ARM64_ALL, CPU_SUBTYPE_X86_64_ALL, CPU_TYPE_ARM64, CPU_TYPE_X86_64};
#[cfg(test)]
use bald_macho::{MH_MAGIC_64, MH_OBJECT};

fn read_at<T: bytemuck::Pod>(data: &[u8], off: usize, what: &str) -> Result<T> {
    let end = off
        .checked_add(std::mem::size_of::<T>())
        .with_context(|| format!("{what} offset overflow"))?;
    let bytes = data
        .get(off..end)
        .with_context(|| format!("truncated {what} at {off:#x}"))?;
    Ok(bytemuck::pod_read_unaligned(bytes))
}

fn array_bounds(data: &[u8], off: usize, count: usize, size: usize, what: &str) -> Result<usize> {
    let end = count
        .checked_mul(size)
        .and_then(|bytes| off.checked_add(bytes))
        .with_context(|| format!("{what} size overflow"))?;
    (end <= data.len())
        .then_some(end)
        .with_context(|| format!("truncated {what}"))
}

pub const FAT_MAGIC: u32 = 0xcafe_babe;
pub const FAT_MAGIC_64: u32 = 0xcafe_babf;
/// Capability bits (pointer auth, etc.) — not part of a subtype's identity.
const CPU_SUBTYPE_MASK: i32 = 0xff00_0000u32 as i32;

fn be32(data: &[u8], off: usize) -> Result<u32> {
    Ok(u32::from_be_bytes(read_at(data, off, "universal header")?))
}

fn be64(data: &[u8], off: usize) -> Result<u64> {
    Ok(u64::from_be_bytes(read_at(data, off, "universal header")?))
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
            u32::from_be_bytes([data[0], data[1], data[2], data[3]]),
            FAT_MAGIC | FAT_MAGIC_64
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
    let is64 = be32(data, 0)? == FAT_MAGIC_64;
    let nfat = be32(data, 4)? as usize;
    // A real universal file holds a handful of slices. The cap stops a corrupt
    // (or merely misidentified) header from spinning a huge loop before the
    // per-entry bounds checks below reject it.
    if nfat > 64 {
        bail!("{name}: not a usable universal file ({nfat} slices claimed)");
    }
    let esize = if is64 { 32 } else { 20 };
    let want_sub = match cputype {
        CPU_TYPE_ARM64 => CPU_SUBTYPE_ARM64_ALL,
        CPU_TYPE_X86_64 => CPU_SUBTYPE_X86_64_ALL,
        _ => 0,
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
        let end = array_bounds(data, off, size, 1, "universal slice")?;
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
        // The message has to say what went wrong AND what the file holds —
        // "not a 64-bit Mach-O object" (the old behaviour) sent you looking
        // for a corrupt file instead of a missing architecture.
        assert!(
            e.contains("lib.a") && e.contains("arm64") && e.contains("x86_64"),
            "{e}"
        );
    }

    /// A slice starts wherever the index says — including at an ODD offset.
    ///
    /// Every caller before universal support was handed the head of a
    /// page-aligned mapping, so the header reads used `bytemuck::from_bytes`,
    /// which panics on a slice not aligned to the header's 4 bytes. A
    /// universal file is the first way to reach them misaligned, and the
    /// offset comes straight out of the input file.
    #[test]
    fn a_slice_at_an_odd_offset_is_read_not_panicked_on() {
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
        hdr.extend_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        hdr.extend_from_slice(&CPU_SUBTYPE_ARM64_ALL.to_le_bytes());
        hdr.extend_from_slice(&MH_OBJECT.to_le_bytes());
        hdr.extend_from_slice(&[0u8; 16]); // ncmds, sizeofcmds, flags, reserved

        const AT: usize = 0x1001; // deliberately odd
        let mut f = Vec::new();
        f.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        f.extend_from_slice(&1u32.to_be_bytes());
        f.extend_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        f.extend_from_slice(&CPU_SUBTYPE_ARM64_ALL.to_be_bytes());
        f.extend_from_slice(&(AT as u32).to_be_bytes());
        f.extend_from_slice(&(hdr.len() as u32).to_be_bytes());
        f.extend_from_slice(&0u32.to_be_bytes());
        f.resize(AT, 0);
        f.extend_from_slice(&hdr);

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
}
