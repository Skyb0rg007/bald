use bald_codeview_types::{FIRST, Index, Map, Space, stable_graph_records};

/// An LF_ARGLIST naming `args`.
fn arglist(args: &[u32]) -> Vec<u8> {
    let mut out = ((6 + args.len() * 4) as u16).to_le_bytes().to_vec();
    out.extend_from_slice(&0x1201u16.to_le_bytes());
    out.extend_from_slice(&(args.len() as u32).to_le_bytes());
    for arg in args {
        out.extend_from_slice(&arg.to_le_bytes());
    }
    out
}

fn stream(records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = 4u32.to_le_bytes().to_vec();
    records.iter().for_each(|record| out.extend_from_slice(record));
    out
}

type Output = Vec<(Index, Vec<u8>, Vec<u8>)>;

fn stable(old: &[u8], new: &[u8], map: &Map) -> Result<Output, String> {
    let records = stable_graph_records(old, new, map).map_err(|error| error.to_string())?;
    Ok(records.into_iter().map(|r| (r.index, r.old, r.new)).collect())
}

#[test]
fn records_remap_both_sides_and_allow_only_primitive_edits() {
    let ty = |value| Index { space: Space::Type, value };
    assert_eq!(stable(&[], &[], &Map::embedded(Vec::new())), Ok(Vec::new()));
    let old = stream(&[arglist(&[0x74, FIRST + 1]), arglist(&[])]);
    let new = stream(&[arglist(&[0x75, FIRST + 1]), arglist(&[])]);
    let map = Map::embedded(vec![ty(FIRST + 5), ty(FIRST + 9)]);
    assert_eq!(
        stable(&old, &new, &map),
        Ok(vec![
            (ty(FIRST + 5), arglist(&[0x74, FIRST + 9]), arglist(&[0x75, FIRST + 9])),
            (ty(FIRST + 9), arglist(&[]), arglist(&[])),
        ])
    );
    assert_eq!(stable(&old, &old, &map).unwrap().len(), 2);
    let changed = stream(&[arglist(&[0x74, FIRST]), arglist(&[])]);
    assert_eq!(stable(&old, &changed, &map), Err("type graph edge changed".into()));
    let shape = stream(&[arglist(&[0x74]), arglist(&[])]);
    assert_eq!(stable(&old, &shape, &map), Err("type graph shape changed".into()));
    let shorter = stream(&[arglist(&[0x74, FIRST + 1])]);
    assert_eq!(stable(&old, &shorter, &map), Err("type graph size changed".into()));
    assert_eq!(stable(&old, &old, &Map::embedded(vec![ty(FIRST)])), Err("type graph size changed".into()));
    assert_eq!(stable(&old[1..], &old, &map), Err("unsupported incremental type signature".into()));
    assert!(stable(&old, &new[..new.len() - 1], &map).is_err());
}
