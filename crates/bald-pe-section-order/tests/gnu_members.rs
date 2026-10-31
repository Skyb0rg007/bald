use bald_coff::CoffObject;
use bald_pe_section_order::{name_key, order};
use bald_pe_section_plan::CallGraphOptions;
use bald_pe_write_plan::Placement;
use bald_pe_write_types::{InputSectionRef, OutputSectionId};

#[test]
fn header_references_without_idata7_group_members_before_tail() {
    let dir = std::env::temp_dir().join(format!("bald-import-order-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sources = [
        ".section .idata$4,\"dr\"\n.quad head\n.section .idata$5,\"dr\"\n.quad head\n",
        ".section .idata$2,\"dr\"\n.globl head\nhead:\n.long 0,0,0\n.rva tail\n.long 0\n.section .idata$4,\"dr\"\n.section .idata$5,\"dr\"\n",
        ".section .idata$4,\"dr\"\n.quad 0\n.section .idata$5,\"dr\"\n.quad 0\n.section .idata$7,\"dr\"\n.globl tail\ntail: .asciz \"d.dll\"\n",
    ];
    let mut data = Vec::new();
    for (i, source) in sources.iter().enumerate() {
        let asm = dir.join(format!("{i}.s"));
        let obj = dir.join(format!("{i}.o"));
        std::fs::write(&asm, source).unwrap();
        let output = std::process::Command::new("clang")
            .args(["--target=x86_64-windows-gnu", "-c"])
            .arg(&asm)
            .arg("-o")
            .arg(&obj)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        data.push(std::fs::read(obj).unwrap());
    }
    let objects: Vec<_> = data
        .iter()
        .enumerate()
        .map(|(i, b)| CoffObject::parse(format!("{i}.o"), b).unwrap())
        .collect();
    let out = OutputSectionId::from_usize_unchecked(0);
    let placements: Vec<_> = objects
        .iter()
        .map(|o| {
            vec![
                Placement {
                    out,
                    ..Default::default()
                };
                o.sections.len()
            ]
        })
        .collect();
    let mut contributions = Vec::new();
    for (oi, object) in objects.iter().enumerate() {
        for si in 0..object.sections.len() {
            let name = object.section_name_at(si);
            if matches!(name, b".idata$4" | b".idata$5") {
                contributions.push((
                    InputSectionRef::from_indices_unchecked(oi, si),
                    out,
                    name_key(name),
                ));
            }
        }
    }
    let sorted = order(
        &objects,
        &placements,
        &Default::default(),
        contributions,
        CallGraphOptions::default(),
        &mut |_| {},
    )
    .unwrap();
    let owners: Vec<_> = sorted.iter().map(|c| c.0.object().index()).collect();
    assert_eq!(owners, [1, 0, 2, 1, 0, 2]);
    std::fs::remove_dir_all(dir).unwrap();
}
