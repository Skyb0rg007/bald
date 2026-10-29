use bald_args_elf::Magic;
use bald_elf_types::Arch;
use bald_layout_script_types::OutSecs;

#[test]
fn shared_backend_descriptions_keep_gnu_query_alignment() {
    for arch in [Arch::X86, Arch::X86_64, Arch::Aarch64, Arch::Riscv64] {
        for (name, alignment) in [
            (".gnu.version", 2),
            (".gnu.version_d", arch.word_size()),
            (".gnu.version_r", arch.word_size()),
            (".plt.got", 8),
            (
                ".eh_frame",
                if arch.is_aarch64() || arch.is_riscv() {
                    0
                } else {
                    arch.word_size()
                },
            ),
        ] {
            if name == ".plt.got" && !matches!(arch, Arch::X86 | Arch::X86_64) {
                continue;
            }
            for (shared, addressed) in [(false, false), (false, true), (true, false), (true, true)]
            {
                let alignment = if shared { alignment } else { 0 };
                let mut script = bald_script_parse::parse(&format!(
                    "qn = ALIGNOF({name}); {}",
                    if addressed {
                        format!("qa = ADDR({name});")
                    } else {
                        String::new()
                    }
                ))
                .unwrap()
                .sections
                .unwrap();
                script.default_precedes = true;
                let mut outputs = OutSecs::default();
                bald_layout_default_queries::materialize(
                    &mut outputs,
                    Some(&script),
                    arch,
                    shared,
                    false,
                    Magic::Normal,
                );
                let id = outputs.by_name[name.as_bytes()];
                let metadata = outputs.secs[id].backend_metadata;
                assert_eq!(
                    metadata.description_alignment(),
                    Some(if addressed {
                        alignment.max(1)
                    } else {
                        alignment
                    }),
                    "{arch:?} {name} shared={shared} addressed={addressed}"
                );
                assert!(!metadata.produced());
            }
        }
    }
}
