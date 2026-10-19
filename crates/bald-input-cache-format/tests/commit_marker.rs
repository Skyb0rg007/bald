use bald_input_cache_format::{CacheHeader, CacheOutputIdentity};

#[test]
fn root_and_output_commit_marker_have_disjoint_wire_fields() {
    let root = CacheHeader::code_root_patch([0xa9; 16]);
    let identity = CacheHeader::output_identity_patch(CacheOutputIdentity::default());
    assert_eq!(identity.bytes().len(), 80);
    assert_eq!(identity.offset() + identity.bytes().len(), root.offset());
    assert_eq!(root.offset() + root.bytes().len(), CacheHeader::PREFIX_LEN);
}
