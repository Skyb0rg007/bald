use bald_args_macho::MachoArgs;
use bald_args_state::{CommonState, ElfLinkState};

pub fn parse(args: &[&str]) -> anyhow::Result<MachoArgs> {
    let mut common = CommonState::default();
    let mut elf_link = ElfLinkState::default();
    let mut macho = MachoArgs::default();
    let mut argv = args.iter().copied();
    while let Some(arg) = argv.next() {
        assert!(bald_args_parse_macho::handle(
            arg,
            &mut argv,
            bald_args_parse_macho::State { common: &mut common, elf_link: &mut elf_link, macho: &mut macho },
        )?);
    }
    Ok(macho)
}
