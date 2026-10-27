//! Small ELF option value types: the memtag note's mode and the raw
//! output formats, kept apart from `bald-args-elf`, whose size is capped.

/// `--android-memtag-mode`: how the kernel should report a tag mismatch.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MemtagMode {
    None,
    Sync,
    Async,
}

impl MemtagMode {
    /// The value the note carries, from Android's `NT_ANDROID_TYPE_MEMTAG`.
    pub fn bits(self) -> u32 {
        match self {
            MemtagMode::None => 0,
            MemtagMode::Async => 1,
            MemtagMode::Sync => 2,
        }
    }
}

/// A loadable image written without the ELF around it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RawFormat {
    /// The bytes, laid out by load address (`objcopy -O binary`).
    Binary,
    /// Intel HEX records.
    Ihex,
    /// Motorola S-records.
    Srec,
    /// Motorola records preceded by GNU symbol records.
    Symbolsrec,
}

impl RawFormat {
    /// The BFD target name, as `--oformat` and `OUTPUT_FORMAT` spell it.
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "binary" => Self::Binary,
            "ihex" => Self::Ihex,
            "srec" => Self::Srec,
            "symbolsrec" => Self::Symbolsrec,
            _ => return None,
        })
    }
}
