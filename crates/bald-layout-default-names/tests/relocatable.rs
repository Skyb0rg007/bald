use bald_elf_types::{EM_ARM, EM_X86_64};
use bald_layout_default_names::{named_by_default_script, named_by_relocatable_script};

#[test]
fn partial_constructor_lists_are_orphans_even_when_final_scripts_name_them() {
    for name in [
        b".ctors".as_slice(),
        b".ctors.65534",
        b".dtors",
        b".dtors.65534",
        b".preinit_array",
        b".init_array",
        b".init_array.101",
        b".fini_array",
        b".fini_array.101",
    ] {
        assert!(named_by_default_script(name));
        assert!(!named_by_relocatable_script(name, EM_X86_64));
        assert!(!named_by_relocatable_script(name, EM_ARM));
    }
}

#[test]
fn arm_partial_script_names_only_unsuffixed_unwind_tables() {
    for name in [b".ARM.exidx".as_slice(), b".ARM.extab"] {
        assert!(named_by_relocatable_script(name, EM_ARM));
        assert!(!named_by_relocatable_script(name, EM_X86_64));
    }
    for name in [b".ARM.exidx.foo".as_slice(), b".ARM.extab.foo", b".ARM.exidxfarcode"] {
        assert!(!named_by_relocatable_script(name, EM_ARM));
    }
}

#[test]
fn partial_scripts_keep_ordinary_sections_named_and_function_sections_orphaned() {
    for machine in [EM_ARM, EM_X86_64] {
        for name in [b".text".as_slice(), b".data", b".bss", b".eh_frame", b".comment"] {
            assert!(named_by_relocatable_script(name, machine));
        }
        for name in [b".text.foo".as_slice(), b".data.foo", b".gnu.linkonce.t.foo"] {
            assert!(!named_by_relocatable_script(name, machine));
        }
    }
}
