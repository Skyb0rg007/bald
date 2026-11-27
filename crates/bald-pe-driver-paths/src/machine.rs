/// The machine of the first object a library holds, as GNU ld judges a
/// library's compatibility: `u16::MAX` for ELF, `None` when unknown (LLVM
/// bitcode, a linker script, no object, unreadable). `read` fills a buffer
/// from an offset in the library.
fn library_machine(mut read: impl FnMut(u64, &mut [u8]) -> Option<()>) -> Option<u16> {
    let machine = |head: &[u8; 8]| {
        let machine = match head {
            [0x7f, b'E', b'L', b'F', ..] => return Some(u16::MAX),
            // A short import or a bigobj names its machine after its signature.
            [0, 0, 0xff, 0xff, _, _, low, high] | [low, high, ..] => u16::from_le_bytes([*low, *high]),
        };
        // i386, ARMNT, AMD64, ARM64.
        matches!(machine, 0x014c | 0x01c4 | 0x8664 | 0xaa64).then_some(machine)
    };
    let mut head = [0; 8];
    read(0, &mut head)?;
    // A PE image (a DLL, which GNU ld links directly) names its machine
    // after the signature `e_lfanew` locates.
    if head.starts_with(b"MZ") {
        let mut at = [0; 4];
        read(0x3c, &mut at)?;
        read(u64::from(u32::from_le_bytes(at)), &mut head)?;
        return head.starts_with(b"PE\0\0").then(|| machine(&[head[4], head[5], 0, 0, 0, 0, 0, 0]))?;
    }
    if &head != b"!<arch>\n" {
        return machine(&head);
    }
    let mut at = 8;
    // Past the symbol indexes and the long-name table, if any.
    for _ in 0..4 {
        let mut header = [0; 60];
        read(at, &mut header)?;
        let name = std::str::from_utf8(&header[..16]).ok()?.trim_end();
        let size: u64 = std::str::from_utf8(&header[48..58]).ok()?.trim().parse().ok()?;
        if !matches!(name, "/" | "//" | "/SYM64/") && !name.starts_with("__.SYMDEF") {
            read(at + 60, &mut head)?;
            return machine(&head);
        }
        at += 60 + size + (size & 1);
    }
    None
}

/// `library_machine` of the file at `path`, reading only what it needs.
pub fn library_file_machine(path: &std::path::Path) -> Option<u16> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path).ok()?;
    library_machine(|at, buffer| {
        file.seek(SeekFrom::Start(at)).ok()?;
        file.read_exact(buffer).ok()
    })
}

/// Whether the library at `path` is for a machine other than `machine`.
pub fn library_file_mismatch(path: &std::path::Path, machine: Option<u16>) -> bool {
    machine.is_some_and(|machine| library_file_machine(path).is_some_and(|found| found != machine))
}

/// `library_machine` of a library in memory.
pub fn library_data_machine(data: &[u8]) -> Option<u16> {
    library_machine(|at, buffer| {
        let at = usize::try_from(at).ok()?;
        buffer.copy_from_slice(data.get(at..at.checked_add(buffer.len())?)?);
        Some(())
    })
}
