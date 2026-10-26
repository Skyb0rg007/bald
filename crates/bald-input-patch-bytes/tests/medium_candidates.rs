use bald_input_patch_bytes::{InputBytes, MAP_ABOVE_BYTES};
use std::sync::Arc;

#[test]
fn medium_candidates_keep_views_alive_and_reject_oversized_or_moved_reads() {
    let temp = tempfile::tempdir().unwrap();
    for len in [4096, MAP_ABOVE_BYTES, MAP_ABOVE_BYTES + 1, (1 << 20) + 64] {
        let path = temp.path().join(format!("input-{len}"));
        std::fs::write(&path, vec![7; len]).unwrap();
        let observed =
            bald_input_cache_io::stat_file_with_metadata(&std::fs::File::open(&path).unwrap())
                .unwrap()
                .1;
        let (bytes, _) =
            InputBytes::read(path.to_str().unwrap(), Some(observed), len as u64, false).unwrap();
        assert_eq!(bytes.len(), len);
        assert_eq!(bytes[0], 7);
        assert_eq!(
            matches!(&bytes, InputBytes::Mapped(_, _)),
            len > MAP_ABOVE_BYTES
        );
        let owner = Arc::new(bytes);
        let view = InputBytes::view(owner.clone(), 1..len - 1).unwrap();
        drop(owner);
        assert_eq!(view.len(), len - 2);
        assert_eq!(view[view.len() - 1], 7);
        assert!(
            InputBytes::read(
                path.to_str().unwrap(),
                Some(observed),
                len as u64 - 1,
                false
            )
            .is_none()
        );
        drop(view);
        std::fs::write(&path, vec![8; len + 1]).unwrap();
        assert!(
            InputBytes::read(
                path.to_str().unwrap(),
                Some(observed),
                (len + 1) as u64,
                false
            )
            .is_none()
        );
    }
}
