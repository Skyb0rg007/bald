fn main() {
    let input = ["-pie", "-T", "/tmp/script46-bounds/gnu.ld", "/tmp/script46-bounds/gnu.o"];
    let std::ops::ControlFlow::Continue(args) = bald_args::parse(input.into_iter()).unwrap() else { panic!("parse control flow"); };
    let script = args.elf.script.script_sections.as_ref().unwrap();
    println!("default_precedes={} has_output_addresses={} owns_addresses={} inserts={}", script.default_precedes,
        script.has_output_addresses(), script.owns_addresses(), script.insert_groups().count());
    for command in script.commands() { println!("{command:?}"); }
}
