use bald_input_format::InputFormat;
use bald_native_types::help_for;

#[test]
fn help_names_each_executable() {
    let std::ops::ControlFlow::Break(help) = bald_args::parse(["--help"].into_iter()).unwrap() else {
        panic!("--help did not return text");
    };
    for (target, title) in [
        (None, "bald — a fast linker for ELF, Mach-O, PE/COFF and WebAssembly\n"),
        (Some(InputFormat::Elf), "bald-elf — a fast ELF linker\n"),
        (Some(InputFormat::Macho), "bald-macho — a fast Mach-O linker\n"),
        (Some(InputFormat::Coff), "bald-pe — a fast PE/COFF linker\n"),
    ] {
        let text = help_for(help.clone(), target);
        assert!(text.starts_with(title), "{text}");
        let name = title.split(' ').next().unwrap();
        assert!(text.contains(&format!("\nUSAGE: {name} [OPTIONS]")), "{text}");
    }
    // Other informational output is left alone.
    let version = format!("{}\n", bald_args_values::VERSION);
    assert_eq!(help_for(version.clone(), Some(InputFormat::Coff)), version);
}
