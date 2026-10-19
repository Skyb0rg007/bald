use bald_veneer_routes::VeneerRoutes;

#[test]
fn prepared_lookup_preserves_sparse_routes_and_duplicate_precedence() {
    let mut pairs: Vec<_> = (0..4096u64).map(|i| (i * 4, i * 7)).collect();
    pairs.extend([(u64::MAX, 42), (12, 99)]);
    let routes = VeneerRoutes::from_pairs(&pairs);
    let lookup = routes.lookup().unwrap();
    for i in 0..4096 {
        assert_eq!(lookup.get(i * 4), Some(if i == 3 { 99 } else { i * 7 }));
        assert_eq!(lookup.get(i * 4 + 1), None);
    }
    assert_eq!(lookup.get(u64::MAX), Some(42));
}

#[test]
fn empty_tables_have_no_prepared_destinations() {
    assert!(VeneerRoutes::default().lookup().is_none());
    let routes = VeneerRoutes::from_pairs(&[]);
    assert_eq!(routes.lookup().unwrap().get(0), None);
}
