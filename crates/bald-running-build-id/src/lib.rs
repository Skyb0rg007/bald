//! The build ID of the program that is running, read from its own image.
//!
//! A relink cache is tied to the linker that wrote it. The linker's file
//! says little of that: a hard link to it (`perf` makes one of every
//! program it records), a copy, or a build cache restored on another
//! machine changes its inode or its times and none of its code.

/// A hash of the running program's `NT_GNU_BUILD_ID`, never zero; `None`
/// where it has none or this system gives no way to its own headers.
pub fn hash() -> Option<u64> {
    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    {
        const PT_PHDR: u32 = 6;
        const PT_NOTE: u32 = 4;
        const NT_GNU_BUILD_ID: u32 = 3;
        // SAFETY: the kernel gives every process the address and count of
        // its program headers, which stay mapped for its lifetime.
        let headers = unsafe {
            let (at, count) = (libc::getauxval(libc::AT_PHDR), libc::getauxval(libc::AT_PHNUM));
            if at == 0 || count == 0 || count > 4096 {
                return None;
            }
            std::slice::from_raw_parts(at as *const libc::Elf64_Phdr, count as usize)
        };
        // Where the image is loaded: its headers say where they would be.
        let own = headers.iter().find(|header| header.p_type == PT_PHDR)?;
        let bias = (headers.as_ptr() as u64).checked_sub(own.p_vaddr)?;
        for header in headers.iter().filter(|header| header.p_type == PT_NOTE) {
            // SAFETY: a note segment of the running image is mapped, readable
            // and `p_memsz` bytes long.
            let mut notes = unsafe {
                std::slice::from_raw_parts(bias.checked_add(header.p_vaddr)? as *const u8, header.p_memsz as usize)
            };
            while let (Some(name), Some(desc), Some(kind)) = (word(notes, 0), word(notes, 4), word(notes, 8)) {
                let at = 12 + name.next_multiple_of(4);
                let id = notes.get(at..at.checked_add(desc)?)?;
                if kind == NT_GNU_BUILD_ID as usize && notes.get(12..12 + name) == Some(b"GNU\0") && !id.is_empty() {
                    let hash = id.iter().fold(0xCBF2_9CE4_8422_2325u64, |hash, &byte| {
                        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01B3)
                    });
                    return Some(hash | 1);
                }
                notes = notes.get(at + desc.next_multiple_of(4)..)?;
            }
        }
        None
    }
    #[cfg(not(all(target_os = "linux", target_pointer_width = "64")))]
    None
}

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
fn word(bytes: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as usize)
}

#[cfg(test)]
mod tests {
    /// Whatever the test binary was linked with, asking twice says the same.
    #[test]
    fn the_running_image_has_one_identity() {
        assert_eq!(super::hash(), super::hash());
        assert_ne!(super::hash(), Some(0));
    }
}
