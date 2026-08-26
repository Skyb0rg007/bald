pub use bald_args_common::{CommonArgs, IcfArg, Input, InputKind};
pub use bald_args_elf::{
    Bsymbolic, BuildId, DebugCompress, ElfArgs, HashStyle, Magic, MemtagMode, OrphanHandling,
    SectionOrder, UndefAction, Unresolved, ZFlags,
};
pub use bald_args_macho::MachoArgs;
pub use bald_args_pe::PeArgs;

/// Parsed linker arguments, separated by ownership and output format.
pub struct Args {
    pub common: CommonArgs,
    pub elf: ElfArgs,
    pub macho: MachoArgs,
    pub pe: PeArgs,
}

impl std::ops::Deref for Args {
    type Target = ElfArgs;

    fn deref(&self) -> &Self::Target {
        &self.elf
    }
}
