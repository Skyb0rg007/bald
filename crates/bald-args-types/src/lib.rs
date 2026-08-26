use bald_args_common::CommonArgs;
use bald_args_elf::ElfArgs;
use bald_args_macho::MachoArgs;
use bald_args_pe::PeArgs;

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
