//! Bald's own LTO controls. They ride the LLVM gold plugin's option list,
//! from the command line to the plugin's loader and to ThinLTO workers, in
//! the spellings below; every reader parses them here, so a spelling lives
//! in one place and no control reaches LLVMgold by a missed filter.
use std::fmt;

/// One of Bald's controls among the plugin options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control<'a> {
    /// `--lto-emit-asm`: write assembly instead of an object.
    EmitAsm,
    /// `--lto-emit-llvm`: write bitcode instead of an object.
    EmitLlvm,
    /// `--thinlto-emit-index-files`.
    EmitIndexFiles,
    /// The native-object prefix of a three-field `--thinlto-prefix-replace`.
    NativePrefix(&'a str),
    /// `--lto=full|thin`.
    UnifiedLto(LtoMode),
    /// LLD's section policy for codegen views.
    SectionPolicy,
    /// A section the section policy keeps.
    UsedSection(&'a str),
    /// `--save-temps=STAGE`.
    SaveTemps(&'a str),
}

/// Which control, without its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlKind {
    EmitAsm,
    EmitLlvm,
    EmitIndexFiles,
    NativePrefix,
    UnifiedLto,
    SectionPolicy,
    UsedSection,
    SaveTemps,
}

/// `--lto`'s mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LtoMode {
    Full,
    Thin,
}

impl LtoMode {
    pub fn parse(mode: &str) -> Option<Self> {
        match mode {
            "full" => Some(Self::Full),
            "thin" => Some(Self::Thin),
            _ => None,
        }
    }
    pub const fn name(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Thin => "thin",
        }
    }
}

const EMIT_ASM: &str = "bald-lld-emit-asm";
const EMIT_LLVM: &str = "bald-lld-emit-llvm";
const EMIT_INDEX_FILES: &str = "bald-thinlto-emit-index-files";
const NATIVE_PREFIX: &str = "bald-thinlto-native-prefix=";
const UNIFIED_LTO: &str = "bald-unified-lto=";
const SECTION_POLICY: &str = "bald-lld-section-policy";
const USED_SECTION: &str = "bald-lld-used-section=";
const SAVE_TEMPS: &str = "bald-save-temps=";

impl<'a> Control<'a> {
    /// The control a plugin option spells, if it is one of Bald's.
    pub fn parse(option: &'a str) -> Option<Self> {
        if !option.starts_with("bald-") {
            return None;
        }
        Some(match option {
            EMIT_ASM => Self::EmitAsm,
            EMIT_LLVM => Self::EmitLlvm,
            EMIT_INDEX_FILES => Self::EmitIndexFiles,
            SECTION_POLICY => Self::SectionPolicy,
            _ => {
                if let Some(prefix) = option.strip_prefix(NATIVE_PREFIX) {
                    Self::NativePrefix(prefix)
                } else if let Some(mode) = option.strip_prefix(UNIFIED_LTO) {
                    Self::UnifiedLto(LtoMode::parse(mode)?)
                } else if let Some(section) = option.strip_prefix(USED_SECTION) {
                    Self::UsedSection(section)
                } else if let Some(stage) = option.strip_prefix(SAVE_TEMPS) {
                    Self::SaveTemps(stage)
                } else {
                    return None;
                }
            }
        })
    }

    pub const fn kind(&self) -> ControlKind {
        match self {
            Self::EmitAsm => ControlKind::EmitAsm,
            Self::EmitLlvm => ControlKind::EmitLlvm,
            Self::EmitIndexFiles => ControlKind::EmitIndexFiles,
            Self::NativePrefix(_) => ControlKind::NativePrefix,
            Self::UnifiedLto(_) => ControlKind::UnifiedLto,
            Self::SectionPolicy => ControlKind::SectionPolicy,
            Self::UsedSection(_) => ControlKind::UsedSection,
            Self::SaveTemps(_) => ControlKind::SaveTemps,
        }
    }

    /// `options` but for controls of `kinds`.
    pub fn without(options: &[String], kinds: &[ControlKind]) -> Vec<String> {
        options.iter().filter(|option| !Self::is(option, kinds)).cloned().collect()
    }

    /// Whether `option` is a control of one of `kinds`.
    pub fn is(option: &str, kinds: &[ControlKind]) -> bool {
        Control::parse(option).is_some_and(|control| kinds.contains(&control.kind()))
    }
}

impl fmt::Display for Control<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmitAsm => f.write_str(EMIT_ASM),
            Self::EmitLlvm => f.write_str(EMIT_LLVM),
            Self::EmitIndexFiles => f.write_str(EMIT_INDEX_FILES),
            Self::NativePrefix(prefix) => write!(f, "{NATIVE_PREFIX}{prefix}"),
            Self::UnifiedLto(mode) => write!(f, "{UNIFIED_LTO}{}", mode.name()),
            Self::SectionPolicy => f.write_str(SECTION_POLICY),
            Self::UsedSection(section) => write!(f, "{USED_SECTION}{section}"),
            Self::SaveTemps(stage) => write!(f, "{SAVE_TEMPS}{stage}"),
        }
    }
}

/// An LTO stage whose intermediate output `--save-temps` keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveTempsStage {
    Resolution,
    Preopt,
    Promote,
    Internalize,
    Import,
    Opt,
    Precodegen,
    Prelink,
    CombinedIndex,
}

impl SaveTempsStage {
    pub const ALL: [Self; 9] = [
        Self::Resolution,
        Self::Preopt,
        Self::Promote,
        Self::Internalize,
        Self::Import,
        Self::Opt,
        Self::Precodegen,
        Self::Prelink,
        Self::CombinedIndex,
    ];
    pub const fn name(self) -> &'static str {
        match self {
            Self::Resolution => "resolution",
            Self::Preopt => "preopt",
            Self::Promote => "promote",
            Self::Internalize => "internalize",
            Self::Import => "import",
            Self::Opt => "opt",
            Self::Precodegen => "precodegen",
            Self::Prelink => "prelink",
            Self::CombinedIndex => "combinedindex",
        }
    }
    pub fn of(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|stage| stage.name() == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controls_round_trip_through_their_spellings() {
        for control in [
            Control::EmitAsm,
            Control::EmitLlvm,
            Control::EmitIndexFiles,
            Control::NativePrefix("a;b;c"),
            Control::UnifiedLto(LtoMode::Thin),
            Control::SectionPolicy,
            Control::UsedSection(".text.keep"),
            Control::SaveTemps("opt"),
        ] {
            let spelled = control.to_string();
            assert_eq!(Control::parse(&spelled), Some(control), "{spelled}");
        }
        assert_eq!(Control::parse("emit-llvm"), None);
        assert_eq!(Control::parse("bald-unified-lto=both"), None);
    }
}
