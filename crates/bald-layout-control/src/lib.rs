//! Command-line controls over where the ELF layout puts things: the section
//! and segment placement options Mold (and some of GNU ld and lld) offer
//! beyond a linker script. They are parsed here, carried as one value through
//! the option pipeline, and read by the layout and output phases.
//!
//! Every field's default is what bald does without the option, so an
//! ordinary link reads nothing here but a few `None`s and empty lists.

use anyhow::{Result, bail};

/// `-z separate-loadable-segments`, `-z separate-code`, `-z noseparate-code`:
/// how much padding goes between LOAD segments whose permissions differ.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SeparateCode {
    /// Every segment starts a new page in memory and in the file, so no two
    /// segments share a page. What bald has always done.
    #[default]
    Loadable,
    /// Only an executable/non-executable boundary is padded in the file;
    /// other boundaries move to the next page in memory while the file
    /// stays contiguous, so a file page is mapped twice.
    Code,
    /// No boundary is padded in the file: the text segment shares its first
    /// and last file pages with its neighbours.
    Off,
}

/// A `--section-order` group: every section of one kind, by its flags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SectionGroup {
    Text,
    Data,
    Rodata,
    Bss,
}

impl SectionGroup {
    /// The group a section falls in, as Mold decides it: NOBITS first, then
    /// executable, then writable, and everything else is read-only data.
    pub fn of(flags: u64, sh_type: u32) -> Self {
        const SHT_NOBITS: u32 = 8;
        const SHF_WRITE: u64 = 1;
        const SHF_EXECINSTR: u64 = 4;
        if sh_type == SHT_NOBITS {
            Self::Bss
        } else if flags & SHF_EXECINSTR != 0 {
            Self::Text
        } else if flags & SHF_WRITE != 0 {
            Self::Data
        } else {
            Self::Rodata
        }
    }
}

/// One token of `--section-order`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OrderToken {
    /// `TEXT`, `DATA`, `RODATA`, `BSS`: the sections of that kind that no
    /// token names individually.
    Group(SectionGroup),
    /// An output section by name, or `EHDR`/`PHDR` for the ELF and program
    /// headers.
    Section(String),
    /// `=ADDR`: continue at this address.
    Addr(u64),
    /// `%ALIGN`: align the current address.
    Align(u64),
    /// `!SYMBOL`: define SYMBOL at the current address.
    Symbol(String),
}

#[derive(Clone, Debug, Default)]
pub struct LayoutControl {
    pub xosegment: bool,
    pub gnu_rosegment: bool,
    /// LLD's large readonly data follows BSS instead of the small-code window.
    pub lrodata_after_bss: bool,
    /// Append the GNU built-in script's linker version to .comment.
    pub linker_version: bool,
    /// GNU NMAGIC retains default-script RELRO placement without a RELRO header.
    pub nmagic_relro: bool,
    /// GNU `--no-toc-sort` preserves command-line order of PPC64 TOC inputs.
    pub no_toc_sort: bool,
    /// `--section-order=ORDER`: the whole allocated image, in order.
    pub section_order: Vec<OrderToken>,
    /// `--section-align=SECTION=ALIGN`, later entries overriding earlier.
    pub section_align: Vec<(String, u64)>,
    /// `--physical-image-base=ADDR`: where the PT_LOAD p_paddr run starts.
    pub physical_image_base: Option<u64>,
    /// `--filler=HEX`: the byte written into file gaps between sections.
    pub filler: Option<u8>,
    /// `-z keep-text-section-prefix`: `.text.hot` and friends stay separate
    /// output sections.
    pub keep_text_section_prefix: bool,
    /// `-z separate-*`, and whether one was given: `--section-order`
    /// implies `separate-loadable-segments` only when none was.
    pub separate_code: Option<SeparateCode>,
    /// `-Trodata-segment=ADDR`: address of the read-only data segment.
    pub rodata_segment: Option<u64>,
    /// Segment names introduced by -Ttext/-Tdata/-Tbss, independent of section overrides.
    pub named_section_segments: [Option<u64>; 3],
    /// `-Tldata-segment=ADDR`: address of the x86-64 large-data segment.
    pub ldata_segment: Option<u64>,
    /// Linking as ld.lld, whose defaults differ from GNU ld's (see
    /// [`LayoutControl::builtin_separate_code`]).
    pub ld_lld: bool,
}

impl LayoutControl {
    pub fn separate_code(&self) -> SeparateCode {
        self.separate_code.unwrap_or_default()
    }

    /// The separation the built-in layout uses: as `-z separate-*` says,
    /// else GNU ld's per-target default — binutils enables `-z separate-code`
    /// only for x86 Linux (ld/configure.tgt), so elsewhere its LOADs share
    /// pages — and bald's own (every LOAD on its own pages) on x86, as
    /// ld.lld or for `--execute-only` code, which may share no page with
    /// readable data.
    pub fn builtin_separate_code(&self, arch: bald_elf_types::Arch, execute_only: bool) -> SeparateCode {
        match self.separate_code {
            Some(separate) => separate,
            None if !self.ld_lld
                && !execute_only
                && !matches!(arch, bald_elf_types::Arch::X86_64 | bald_elf_types::Arch::X86) =>
            {
                SeparateCode::Off
            }
            None => SeparateCode::Loadable,
        }
    }

    /// Whether a linker script's code gets segments of its own: as
    /// `-z [no]separate-code` says, else GNU ld's default — on for x86.
    pub fn script_separate_code(&self, arch: bald_elf_types::Arch) -> bool {
        match self.separate_code {
            Some(SeparateCode::Off) => false,
            Some(SeparateCode::Code | SeparateCode::Loadable) => true,
            None => !self.ld_lld && matches!(arch, bald_elf_types::Arch::X86_64 | bald_elf_types::Arch::X86),
        }
    }

    /// Whether the built-in layout keeps the headers out of a first, code
    /// segment: under GNU ld's `-z separate-code`, and always as ld.lld,
    /// whose headers ride in its read-only segment (`--no-rosegment` lets
    /// them join the code, which `headers_apart` decides).
    pub fn headers_off_code(&self, arch: bald_elf_types::Arch) -> bool {
        self.ld_lld || !self.gnu_rosegment && self.script_separate_code(arch)
    }

    /// The alignment `--section-align` asks of an output section.
    pub fn section_align(&self, name: &[u8]) -> Option<u64> {
        self.section_align.iter().rev().find(|(n, _)| n.as_bytes() == name).map(|&(_, align)| align)
    }

    /// Names `--section-order` defines with `!SYMBOL`.
    pub fn order_symbols(&self) -> impl Iterator<Item = &str> {
        self.section_order.iter().filter_map(|token| match token {
            OrderToken::Symbol(name) => Some(name.as_str()),
            OrderToken::Group(_) | OrderToken::Section(_) | OrderToken::Addr(_) | OrderToken::Align(_) => None,
        })
    }
}

/// A number as Mold's `parse_number` reads one: `0x` hexadecimal, a leading
/// `0` octal, otherwise decimal.
pub fn parse_number(option: &str, text: &str) -> Result<u64> {
    let parsed = if let Some(hex) = text.strip_prefix("0x").or(text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else if text.len() > 1
        && let Some(octal) = text.strip_prefix('0')
    {
        u64::from_str_radix(octal, 8)
    } else {
        text.parse()
    };
    parsed.map_err(|_| anyhow::anyhow!("{option}: not a number: {text}"))
}

/// `--section-order=ORDER`: whitespace-separated tokens.
pub fn parse_section_order(arg: &str) -> Result<Vec<OrderToken>> {
    let mut tokens = Vec::new();
    for tok in arg.split([' ', '\t']).filter(|t| !t.is_empty()) {
        let group = match tok.to_ascii_uppercase().as_str() {
            "TEXT" => Some(SectionGroup::Text),
            "DATA" => Some(SectionGroup::Data),
            "RODATA" => Some(SectionGroup::Rodata),
            "BSS" => Some(SectionGroup::Bss),
            _ => None,
        };
        let number = |digits: &str| -> Option<u64> {
            match digits.strip_prefix("0x").or(digits.strip_prefix("0X")) {
                Some(hex) if !hex.is_empty() => u64::from_str_radix(hex, 16).ok(),
                Some(_) => None,
                None => digits.parse().ok(),
            }
        };
        let token = if let Some(group) = group {
            OrderToken::Group(group)
        } else if tok.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.') {
            OrderToken::Section(tok.to_string())
        } else if let Some(value) = tok.strip_prefix('=').and_then(number) {
            OrderToken::Addr(value)
        } else if let Some(value) = tok.strip_prefix('%').and_then(number) {
            if !value.is_power_of_two() {
                bail!("--section-order: alignment must be a power of two: {tok}");
            }
            OrderToken::Align(value)
        } else if let Some(name) = tok.strip_prefix('!').filter(|n| !n.is_empty()) {
            OrderToken::Symbol(name.to_string())
        } else {
            bail!("--section-order: parse error: {arg}");
        };
        tokens.push(token);
    }
    // The ELF header has to be at file offset 0, which only the first thing
    // placed can be. Mold checks this among named sections; a group placed
    // before it would move it just the same, so groups count here too.
    let mut placed = tokens.iter().filter(|t| matches!(t, OrderToken::Section(_) | OrderToken::Group(_)));
    placed.next();
    if placed.any(|t| matches!(t, OrderToken::Section(name) if name == "EHDR")) {
        bail!("--section-order: EHDR must be the first section specifier: {arg}");
    }
    Ok(tokens)
}

/// `--section-align=SECTION=ALIGN`.
pub fn parse_section_align(arg: &str) -> Result<(String, u64)> {
    let Some((name, value)) = arg.split_once('=').filter(|(n, v)| !n.is_empty() && !v.is_empty()) else {
        bail!("--section-align: syntax error: {arg}");
    };
    let align = parse_number("--section-align", value)?;
    if !align.is_power_of_two() {
        bail!("--section-align={arg}: value must be a power of 2");
    }
    Ok((name.to_string(), align))
}

/// `--filler=HEX`: one byte, in hexadecimal with or without `0x`.
pub fn parse_filler(arg: &str) -> Result<u8> {
    let digits = arg.strip_prefix("0x").or(arg.strip_prefix("0X")).unwrap_or(arg);
    match u64::from_str_radix(digits, 16) {
        Ok(value) => u8::try_from(value).map_err(|_| anyhow::anyhow!("--filler={arg}: the filler is a single byte")),
        Err(_) => bail!("--filler: not a hexadecimal number: {arg}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn section_order_tokens() {
        let order = parse_section_order("=0x10000 EHDR PHDR  %4096 !start text .data.foo =42 BSS").unwrap();
        assert_eq!(
            order,
            vec![
                OrderToken::Addr(0x10000),
                OrderToken::Section("EHDR".into()),
                OrderToken::Section("PHDR".into()),
                OrderToken::Align(4096),
                OrderToken::Symbol("start".into()),
                OrderToken::Group(SectionGroup::Text),
                OrderToken::Section(".data.foo".into()),
                OrderToken::Addr(42),
                OrderToken::Group(SectionGroup::Bss),
            ]
        );
        assert!(parse_section_order("TEXT EHDR").is_err());
        assert!(parse_section_order("=zz").is_err());
        assert!(parse_section_order("%3").is_err());
        assert!(parse_section_order("!").is_err());
    }

    #[test]
    fn section_align_and_filler() {
        assert_eq!(parse_section_align(".data=0x1000").unwrap(), (".data".to_string(), 0x1000));
        assert!(parse_section_align(".data=3").is_err());
        assert!(parse_section_align(".data").is_err());
        assert_eq!(parse_filler("0xcc").unwrap(), 0xcc);
        assert_eq!(parse_filler("90").unwrap(), 0x90);
        assert!(parse_filler("0x1234").is_err());
        assert!(parse_filler("zz").is_err());
        assert_eq!(parse_number("x", "010").unwrap(), 8);
        assert_eq!(parse_number("x", "0").unwrap(), 0);
    }
}
