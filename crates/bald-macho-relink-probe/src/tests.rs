use super::fits_archive;
use bald_macho_patch_snapshot::loading::Loading;
use bald_macho_patch_snapshot::providers::Providers;
use bald_macho_patch_snapshot::{FileRecord, MemberKind, MemberRecord, ObjectRecord};
use bald_macho_types::{CPU_TYPE_ARM64, MH_MAGIC_64, MH_OBJECT};

fn entry(name: &str, body: &[u8], bsd: bool) -> Vec<u8> {
    let (name, payload) = if bsd {
        let mut payload = name.as_bytes().to_vec();
        payload.extend_from_slice(body);
        (format!("#1/{}", name.len()), payload)
    } else {
        (format!("{name}/"), body.to_vec())
    };
    let header = format!(
        "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        0,
        0,
        0,
        0,
        payload.len()
    );
    assert_eq!(header.len(), 60);
    let mut bytes = header.into_bytes();
    bytes.extend_from_slice(&payload);
    if bytes.len() % 2 != 0 {
        bytes.push(b'\n');
    }
    bytes
}

#[test]
fn archive_preflight_is_a_refusal_filter_and_skips_unselected_bodies() {
    let object: Vec<u8> = [
        MH_MAGIC_64,
        u32::try_from(CPU_TYPE_ARM64).unwrap(),
        0,
        MH_OBJECT,
        0,
        0,
        0,
        0,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    let parsed = bald_macho_input::parse_bytes("part.o".into(), &object).unwrap();
    let shape = bald_macho_patch_snapshot::fingerprint::structure(&parsed);
    for bsd in [false, true] {
        let mut data = bald_ar::ARCHIVE_MAGIC.to_vec();
        if bsd {
            data.extend(entry("__.SYMDEF", &[0; 8], true));
        }
        data.extend(entry("part.o", &object, bsd));
        let mut record = FileRecord {
            path: "lib.a".into(),
            archive: true,
            members: vec![MemberRecord {
                name: "part.o".into(),
                content: 42,
                loading: Loading::UNKNOWN,
                providers: Providers::default(),
                kind: MemberKind::Unlinked { symbols: 7 },
            }],
        };
        // Unselected bytes still need the authoritative selection/loading proof.
        assert!(fits_archive(&record, &data));
        record.members[0].kind = MemberKind::Linked(ObjectRecord {
            structure: shape,
            sections: Vec::new(),
        });
        assert!(fits_archive(&record, &data));
        record.members[0].kind = MemberKind::Linked(ObjectRecord {
            structure: shape.wrapping_add(1).max(1),
            sections: Vec::new(),
        });
        assert!(!fits_archive(&record, &data));
        record.members[0].kind = MemberKind::Linked(ObjectRecord {
            structure: 0,
            sections: Vec::new(),
        });
        assert!(fits_archive(&record, &data));
        record.members[0].name = "renamed.o".into();
        // Name churn belongs to the full proof's positional/unit matching.
        assert!(fits_archive(&record, &data));
        assert!(fits_archive(&record, &data[..12]));
    }
}
