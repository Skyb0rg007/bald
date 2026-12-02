use bald_args_common::CommonArgs;
use bald_args_elf::ElfArgs;
use bald_args_macho::MachoArgs;
use bald_args_pe::PeArgs;

/// Parsed linker arguments, separated by ownership and output format.
pub struct Args<'arg> {
    pub gnu_pe: bool,
    /// Parser-only token roles consumed when the runtime hashes argv.
    pub relink_ignored_args: bald_args_common::IgnoredArgs<'arg>,
    pub common: CommonArgs<'arg>,
    pub elf: ElfArgs,
    pub macho: MachoArgs,
    pub pe: PeArgs,
}
