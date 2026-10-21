use bald_cache_codec::Cursor;
use bald_pe_incr_roots::order::Order;
use bald_pe_incr_roots::{Action, Root, Roots};
#[test]
fn ordered_roots_reopen_the_current_sealed_id_without_serializing_transient_members() {
    let mut roots = Roots::record(std::iter::once(Root {
        key: 7,
        action: Action::Entry,
    }));
    roots.selection_order = Some(Box::new(Order {
        root: [9; 16],
        inline: Vec::new(),
        owners: Some(vec![3, 1].into_boxed_slice()),
    }));
    let mut fixed = Vec::new();
    roots.encode(&mut fixed);
    let mut cursor = Cursor::new(&fixed);
    let mut decoded = Roots::parse_ordered(&mut cursor).unwrap();
    assert!(cursor.is_done());
    assert_eq!(decoded.selection_order.as_ref().unwrap().root, [9; 16]);
    assert!(decoded.selection_order.as_ref().unwrap().owners.is_none());
    roots.selection_order.as_mut().unwrap().root = [11; 16];
    let mut tail = Vec::new();
    roots.encode_updates(&mut tail);
    let mut cursor = Cursor::new(&tail);
    decoded.read_updates(&mut cursor).unwrap();
    assert!(cursor.is_done());
    assert_eq!(decoded.selection_order.unwrap().root, [11; 16]);
}
#[test]
fn ordinary_root_wire_remains_readable_without_an_order_extension() {
    let roots = Roots::record(std::iter::once(Root {
        key: 4,
        action: Action::Entry,
    }));
    let mut fixed = Vec::new();
    roots.encode(&mut fixed);
    let mut cursor = Cursor::new(&fixed);
    let decoded = Roots::parse(&mut cursor).unwrap();
    assert!(cursor.is_done());
    assert!(decoded.selection_order.is_none());
    let mut tail = Vec::new();
    roots.encode_updates(&mut tail);
    assert!(tail.is_empty());
}

#[test]
fn inline_order_facts_follow_current_tail_and_promote_to_a_sealed_root() {
    let mut roots = Roots::default();
    roots.selection_order = Some(Box::new(Order {
        root: [0; 16],
        inline: vec![7; 192],
        owners: None,
    }));
    let mut fixed = Vec::new();
    roots.encode(&mut fixed);
    let mut cursor = Cursor::new(&fixed);
    let mut decoded = Roots::parse_ordered(&mut cursor).unwrap();
    assert!(cursor.is_done());
    assert_eq!(
        decoded.selection_order.as_ref().unwrap().inline,
        vec![7; 192]
    );
    roots.selection_order.as_mut().unwrap().inline = vec![8; 220];
    let mut tail = Vec::new();
    roots.encode_updates(&mut tail);
    let mut cursor = Cursor::new(&tail);
    decoded.read_updates(&mut cursor).unwrap();
    assert!(cursor.is_done());
    assert_eq!(
        decoded.selection_order.as_ref().unwrap().inline,
        vec![8; 220]
    );
    roots.selection_order.as_mut().unwrap().root = [9; 16];
    roots.selection_order.as_mut().unwrap().inline.clear();
    tail.clear();
    roots.encode_updates(&mut tail);
    let mut cursor = Cursor::new(&tail);
    decoded.read_updates(&mut cursor).unwrap();
    assert!(cursor.is_done());
    assert_eq!(decoded.selection_order.as_ref().unwrap().root, [9; 16]);
    assert!(decoded.selection_order.as_ref().unwrap().inline.is_empty());
}
#[test]
fn inline_order_payload_bounds_fail_closed() {
    for size in [0, 1025] {
        let mut roots = Roots::default();
        roots.selection_order = Some(Box::new(Order {
            root: [0; 16],
            inline: vec![7; size],
            owners: None,
        }));
        let mut bytes = Vec::new();
        roots.encode(&mut bytes);
        assert!(Roots::parse_ordered(&mut Cursor::new(&bytes)).is_none());
    }
}
