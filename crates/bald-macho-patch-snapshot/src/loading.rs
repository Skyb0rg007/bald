//! Loading facts that section/body patching cannot update. Keep these
//! separate from symbol selection so unrelated unselected definitions can
//! still change without discarding an incremental patch.
use bald_binary_read::{pod, read_u32_le, slice};
use bald_input_fingerprint::probe_hash;
use bald_macho_types::{LC_LINKER_OPTION, LC_SEGMENT_64, LoadCommand, MachHeader64};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Loading {
    pub fingerprint: u64,
    pub objc: bool,
    pub autolink: bool,
}

impl Loading {
    pub const UNKNOWN: Self = Self {
        fingerprint: 0,
        objc: true,
        autolink: true,
    };

    /// Read only the bounded load commands, without parsing body bytes,
    /// relocations or symbols. Section geometry is not a loading dependency.
    pub fn of(data: &[u8]) -> Option<Self> {
        let header: MachHeader64 = pod(data, 0)?;
        let commands = slice(data, 32, header.sizeofcmds as usize)?;
        let mut fingerprint = probe_hash(data.get(4..12)?);
        let mut objc = false;
        let mut autolink = false;
        let mut at = 0usize;
        for _ in 0..header.ncmds {
            let command: LoadCommand = pod(commands, at)?;
            if command.cmdsize < 8 {
                return None;
            }
            let bytes = slice(commands, at, command.cmdsize as usize)?;
            match command.cmd {
                LC_LINKER_OPTION => {
                    autolink = true;
                    fingerprint = (fingerprint.rotate_left(27) ^ probe_hash(bytes))
                        .wrapping_mul(0x0000_0100_0000_01B3);
                }
                LC_SEGMENT_64 => {
                    let count = read_u32_le(bytes, 64)? as usize;
                    let sections = slice(bytes, 72, count.checked_mul(80)?)?;
                    for section in sections.as_chunks::<80>().0 {
                        let name = section[..16].split(|&byte| byte == 0).next()?;
                        objc |= name.starts_with(b"__objc_") || name == b"__cfstring";
                    }
                }
                _ => {}
            }
            at = at.checked_add(bytes.len())?;
        }
        Some(Self {
            fingerprint,
            objc,
            autolink,
        })
    }
}
