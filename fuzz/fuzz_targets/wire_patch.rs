#![no_main]
//! The wire helpers walk raw bytes without `BytePacketBuffer`'s bounds
//! discipline: `scan_ttl_offsets` and `strip_padding` run over every upstream
//! reply before it is cached. Both index slices directly, and the offsets the
//! scan returns are handed to `patch_ttls`, which does not re-check them — a bad
//! offset there is an out-of-bounds write on the cache path, reachable from any
//! upstream reply.
use libfuzzer_sys::fuzz_target;
use numa::wire::{min_ttl_from_wire, pad_query, patch_ttls, scan_ttl_offsets, strip_padding};

fuzz_target!(|data: &[u8]| {
    if let Ok(meta) = scan_ttl_offsets(data) {
        assert!(meta.answer_count <= meta.ttl_offsets.len());
        for &off in &meta.ttl_offsets {
            // Not `off + 4 <= len`: that sum wraps in release, so the very
            // offset worth catching would slip through the assert.
            assert!(
                data.len().checked_sub(off).is_some_and(|rest| rest >= 4),
                "scan_ttl_offsets handed patch_ttls a TTL offset past the wire"
            );
        }
        let _ = min_ttl_from_wire(data, &meta);
        patch_ttls(&mut data.to_vec(), &meta.ttl_offsets, 60);
    }

    let mut padded = data.to_vec();
    pad_query(&mut padded);
    if padded != data {
        assert_eq!(padded.len() % 128, 0);
        assert_eq!(padded[..12], data[..12]);
        let mut again = padded.clone();
        pad_query(&mut again);
        assert_eq!(again, padded);
        strip_padding(&mut again);
        assert!(again.len() < padded.len());
        pad_query(&mut again);
        assert_eq!(again, padded);
    }
    let mut bare = data.to_vec();
    strip_padding(&mut bare);
    let mut again = bare.clone();
    strip_padding(&mut again);
    assert_eq!(again, bare);
});
