/// Check native ELF execution before probing runtime prerequisites.
pub fn runtime_host(available: impl FnOnce() -> bool, missing: &str) -> bool {
    if !bald_test_support_base::elf_core::elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return false;
    }
    if !available() {
        eprintln!("{missing}");
        return false;
    }
    true
}
