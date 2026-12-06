pub mod relocation_packing;

/// `--android-memtag-mode`: how the kernel should report a tag mismatch.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MemtagMode {
    None,
    Sync,
    Async,
}

impl MemtagMode {
    /// The value the note carries, from Android's `NT_ANDROID_TYPE_MEMTAG`.
    fn bits(self) -> u32 {
        match self {
            MemtagMode::None => 0,
            MemtagMode::Async => 1,
            MemtagMode::Sync => 2,
        }
    }

    fn parse(mode: &str) -> Option<Self> {
        Some(match mode {
            "none" => MemtagMode::None,
            "sync" => MemtagMode::Sync,
            "async" => MemtagMode::Async,
            _ => return None,
        })
    }
}

/// DT_AARCH64_MEMTAG_MODE, DT_AARCH64_MEMTAG_HEAP and DT_AARCH64_MEMTAG_STACK.
pub const DT_AARCH64_MEMTAG: [i64; 3] = [0x7000_0009, 0x7000_000b, 0x7000_000c];

/// A memory-tagging request, in either spelling. LLD 23's `-z memtag-mode=`,
/// `-z memtag-heap` and `-z memtag-stack` give a dynamic AArch64 output its
/// DT_AARCH64_MEMTAG_* tags and, with `--android-memtag-note`, Android's
/// `.note.android.memtag`. Bald's older `--android-memtag-mode` family writes
/// the note on its own, on any target, and no tags.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Memtag {
    mode: Option<MemtagMode>,
    heap: bool,
    stack: bool,
    /// `--android-memtag-note`; as in LLD 23, a later `--no-` form does not
    /// cancel it.
    note: bool,
    /// Set by the `--android-memtag-*` spellings.
    legacy: bool,
}

impl Memtag {
    /// An LLD 23 `-z` keyword; false when `kw` is none of them.
    pub fn z_keyword(&mut self, kw: &str) -> anyhow::Result<bool> {
        match kw {
            "memtag-heap" => self.heap = true,
            "memtag-stack" => self.stack = true,
            _ => {
                let Some(mode) = kw.strip_prefix("memtag-mode=") else {
                    return Ok(false);
                };
                self.mode = Some(
                    MemtagMode::parse(mode).ok_or_else(|| anyhow::anyhow!("unknown -z memtag-mode= value: {mode}"))?,
                );
            }
        }
        Ok(true)
    }

    /// A `--android-memtag-*` long option; false when `arg` is none of them.
    /// `value` takes the separate argument of `--android-memtag-mode`.
    pub fn long_option<'a>(
        &mut self,
        arg: &'a str,
        value: impl FnOnce() -> anyhow::Result<&'a str>,
    ) -> anyhow::Result<bool> {
        let mode = match arg {
            "--android-memtag-note" => {
                self.note = true;
                return Ok(true);
            }
            "--no-android-memtag-note" => return Ok(true),
            "--android-memtag-heap" | "--no-android-memtag-heap" => {
                self.heap = !arg.starts_with("--no-");
                return Ok(true);
            }
            "--android-memtag-stack" | "--no-android-memtag-stack" => {
                self.stack = !arg.starts_with("--no-");
                return Ok(true);
            }
            "--android-memtag-mode" => value()?,
            _ => match arg.strip_prefix("--android-memtag-mode=") {
                Some(mode) => mode,
                None => return Ok(false),
            },
        };
        self.mode = Some(
            MemtagMode::parse(mode)
                .ok_or_else(|| anyhow::anyhow!("--android-memtag-mode: expected none, sync or async, got {mode}"))?,
        );
        self.legacy = true;
        Ok(true)
    }

    /// LLD 23 drops the switches, with a warning each, when no mode tags
    /// memory.
    pub fn settle(&mut self, mut warn: impl FnMut(&str)) {
        if self.legacy || self.tags().is_some() {
            return;
        }
        for (given, name) in
            [(self.stack, "-z memtag-stack"), (self.heap, "-z memtag-heap"), (self.note, "--android-memtag-note")]
        {
            if given {
                warn(&format!("-z memtag-mode is none, leaving {name} a no-op"));
            }
        }
        *self = Self::default();
    }

    fn tags(&self) -> Option<MemtagMode> {
        self.mode.filter(|mode| *mode != MemtagMode::None)
    }

    /// The note's descriptor word, when the output carries the note.
    pub fn note_bits(&self, aarch64: bool) -> Option<u32> {
        let mode = if self.legacy { self.mode? } else { self.tags().filter(|_| self.note && aarch64)? };
        Some(mode.bits() | u32::from(self.heap) << 2 | u32::from(self.stack) << 3)
    }

    /// The values of [`DT_AARCH64_MEMTAG`], when a dynamic output takes them.
    pub fn dynamic_tags(&self, aarch64: bool) -> Option<[bool; 3]> {
        let mode = self.tags().filter(|_| aarch64 && !self.legacy)?;
        Some([mode == MemtagMode::Async, self.heap, self.stack])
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
    pub fn name(self) -> &'static str {
        match self {
            Self::Binary => "binary",
            Self::Ihex => "ihex",
            Self::Srec => "srec",
            Self::Symbolsrec => "symbolsrec",
        }
    }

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
