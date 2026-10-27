use bald_script_name::Name;
use bald_script_sections::Sections;

fn sections(aliases: Vec<(Name, Name)>) -> Sections {
    Sections::from_parsed(vec![], vec![], vec![], vec![], aliases, vec![])
}

#[test]
fn alias_search_preserves_byte_identity_and_first_duplicate() {
    let mut aliases = (0..128)
        .rev()
        .map(|index| (format!("a{index}").into(), format!("r{index}").into()))
        .collect::<Vec<(Name, Name)>>();
    aliases.extend([
        (b"a\xff".as_slice().into(), "raw".into()),
        ("a0".into(), "later".into()),
        ("chain".into(), "a127".into()),
    ]);
    let sections = sections(aliases);
    for index in 0..128 {
        assert_eq!(
            sections.region_of(format!("a{index}").as_bytes()),
            format!("r{index}").as_bytes()
        );
    }
    assert_eq!(sections.region_of(b"a\xff"), b"raw");
    assert_eq!(sections.region_of(b"a\xef\xbf\xbd"), b"a\xef\xbf\xbd");
    assert_eq!(sections.region_of(b"chain"), b"r127");
    assert_eq!(sections.region_of(b"missing"), b"missing");
    // Resolving aliases must not reorder their externally visible slice.
    assert_eq!(sections.aliases()[0].0, "a127");
    assert_eq!(sections.aliases().last().unwrap().0, "chain");
}

#[test]
fn empty_aliases_and_eight_hop_cycle_bound_are_retained() {
    assert_eq!(sections(vec![]).region_of(b"ram"), b"ram");
    let aliases = (0..10)
        .map(|index| {
            (
                format!("a{index}").into(),
                format!("a{}", (index + 1) % 10).into(),
            )
        })
        .collect();
    assert_eq!(sections(aliases).region_of(b"a0"), b"a8");
}
