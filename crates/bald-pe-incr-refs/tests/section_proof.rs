use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386,
    IMAGE_REL_AMD64_ADDR64, IMAGE_REL_ARM64_ADDR64, IMAGE_REL_I386_DIR32, Reloc, SymbolId,
};
use bald_pe_incr_refs::{CodeReferences, InteriorTargets, RelocationOptions};
use bald_pe_write_plan::NO_RVA;
use bald_test_support_pe::coff_proof::{bytes, roles};

#[test]
fn mixed_references_preserve_private_code_data_and_external_obligations() {
    for (machine, kind) in [
        (IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_ADDR64),
        (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_ADDR64),
        (IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_DIR32),
    ] {
        for depth in [0, 1, 4, 64] {
            for mode in ["code", "unshared", "nodup", "plain", "unwind", "cycle"] {
                if mode == "unshared" && depth == 0 {
                    continue;
                }
                let bytes = bytes(depth, mode, machine);
                let object = CoffObject::parse("proof.obj", &bytes).unwrap();
                let roles = roles(depth, mode);
                let targets = InteriorTargets::new(2);
                let options = RelocationOptions {
                    machine,
                    mingw: false,
                    gnu: false,
                    fixed: false,
                    image_base: 0,
                    data_crcs: None,
                    interiors: Some(&targets),
                };
                let mut proof = options.proof(&object, 1, 0, &roles).unwrap();
                let private = Reloc {
                    virtual_address: 0,
                    symbol: SymbolId::from_u32(0),
                    rtype: kind,
                };
                let external = Reloc {
                    symbol: SymbolId::from_u32(1),
                    ..private
                };
                let mut expected = CodeReferences::default();
                for i in 0..32 {
                    // Repeated data records must not suppress later code records.
                    proof.record(private, 0, 0x3000 + i * 16, false);
                    proof.record(private, 0, 0x2000 + i * 16, true);
                    proof.record(private, 0, 0x2000 + i * 16, true);
                    proof.record(external, 0, 0x4000 + i * 16, true);
                    proof.record(private, NO_RVA, 0x5000 + i * 16, true);
                    proof.record(
                        Reloc {
                            rtype: 0,
                            ..private
                        },
                        0,
                        0x6000,
                        true,
                    );
                    if mode == "code" {
                        expected.retained.push(0x2000 + i * 16);
                    }
                    if mode != "unwind" {
                        expected.entry.push(0x4000 + i * 16);
                    }
                    expected.entry.push(0x5000 + i * 16);
                }
                if mode == "code" {
                    expected.data_objects = vec![1];
                }
                expected.normalize();
                assert_eq!(targets.into_targets(), expected, "{machine} {depth} {mode}");
            }
        }
    }
}

#[test]
fn each_section_proof_classifies_its_own_role() {
    let bytes = bytes(4, "unshared", IMAGE_FILE_MACHINE_AMD64);
    let object = CoffObject::parse("proof.obj", &bytes).unwrap();
    let roles = roles(4, "unshared");
    let targets = InteriorTargets::new(1);
    let options = RelocationOptions {
        machine: IMAGE_FILE_MACHINE_AMD64,
        mingw: false,
        gnu: false,
        fixed: false,
        image_base: 0,
        data_crcs: None,
        interiors: Some(&targets),
    };
    let private = Reloc {
        virtual_address: 0,
        symbol: SymbolId::from_u32(0),
        rtype: IMAGE_REL_AMD64_ADDR64,
    };
    for section in [0, 4, 0, 4] {
        let mut proof = options.proof(&object, 0, section, &roles).unwrap();
        for _ in 0..16 {
            proof.record(private, 0, 0x4000, true);
        }
    }
    assert_eq!(targets.into_targets().retained, vec![0x4000]);
}
