use super::{decode, encode};
use crate::{Node, identity};
use std::{hint::black_box, time::Instant};

fn fixture(count: usize, shape: &str) -> Vec<Node> {
    let ids: Vec<_> = (0..count).map(|i| identity(b"codec/graph.o", i)).collect();
    (0..count)
        .map(|i| Node {
            id: ids[i],
            edges: match shape {
                "empty" => Vec::new(),
                "chain" => ids.get(i + 1).copied().into_iter().collect(),
                "fanout" => (1..=8).map(|j| ids[(i + j) % count]).collect(),
                _ => unreachable!(),
            },
            root: i % 64 == 0,
            live: i % 64 < 32,
        })
        .collect()
}

fn fingerprint(nodes: &[Node]) -> u64 {
    let mut h = 0u64;
    for node in nodes {
        for b in node.id.iter().chain(node.edges.iter().flatten()) {
            h = h.wrapping_mul(31).wrapping_add((*b).into());
        }
        h = h.wrapping_mul(31).wrapping_add(u64::from(node.root));
        h = h.wrapping_mul(31).wrapping_add(u64::from(node.live));
    }
    h
}

#[test]
#[ignore = "component performance measurement"]
fn benchmark_codec() {
    for (count, iterations) in [(0, 2000), (1, 2000), (32, 200), (4096, 5), (65536, 1)] {
        for shape in ["empty", "chain", "fanout"] {
            let nodes = fixture(count, shape);
            let bytes = encode(&nodes).unwrap();
            let hash = fingerprint(&nodes);
            assert_eq!(fingerprint(&decode(&bytes).unwrap()), hash);
            let mut elapsed = 0;
            for _ in 0..iterations {
                let start = Instant::now();
                let output = encode(black_box(&nodes)).unwrap();
                elapsed += start.elapsed().as_nanos();
                black_box(output);
            }
            println!(
                "BENCH {{\"case\":\"encode-{count}-{shape}\",\"iterations\":{iterations},\"ns\":{elapsed},\"fingerprint\":{hash}}}"
            );
            let mut elapsed = 0;
            for _ in 0..iterations {
                let start = Instant::now();
                let output = decode(black_box(&bytes)).unwrap();
                elapsed += start.elapsed().as_nanos();
                black_box(output);
            }
            println!(
                "BENCH {{\"case\":\"decode-{count}-{shape}\",\"iterations\":{iterations},\"ns\":{elapsed},\"fingerprint\":{hash}}}"
            );
        }
    }
}

#[test]
fn binary_records_have_an_exact_wire_contract_and_bounded_counts() {
    let node = Node {
        id: [0x12; 16],
        edges: vec![[0xab; 16]],
        root: true,
        live: false,
    };
    let mut expected = b"BALDGRF2".to_vec();
    expected.extend_from_slice(&1u64.to_le_bytes());
    expected.extend_from_slice(&[0x12; 16]);
    expected.extend_from_slice(&[1, 0]);
    expected.extend_from_slice(&1u64.to_le_bytes());
    expected.extend_from_slice(&[0xab; 16]);
    assert_eq!(encode(&[node]).unwrap(), expected);
    let restored = decode(&expected).unwrap();
    assert_eq!(restored[0].id, [0x12; 16]);
    assert_eq!(restored[0].edges, [[0xab; 16]]);
    assert!(restored[0].root && !restored[0].live);
    for end in 0..expected.len() {
        assert!(decode(&expected[..end]).is_none(), "end={end}");
    }
    for offset in [0, 8, 32, 33, 34] {
        let mut corrupt = expected.clone();
        if matches!(offset, 8 | 34) {
            corrupt[offset..offset + 8].fill(0xff);
        } else {
            corrupt[offset] = 2;
        }
        assert!(decode(&corrupt).is_none(), "offset={offset}");
    }
    expected.push(0);
    assert!(decode(&expected).is_none());
    assert!(decode(b"[]").is_none());
    assert!(decode(&encode(&[]).unwrap()).unwrap().is_empty());
}

#[test]
fn binary_roundtrip_preserves_json_node_semantics() {
    for count in [0, 1, 32, 4096] {
        for shape in ["empty", "chain", "fanout"] {
            let nodes = fixture(count, shape);
            let legacy = serde_json::to_vec(&nodes).unwrap();
            let restored = decode(&encode(&nodes).unwrap()).unwrap();
            assert_eq!(serde_json::to_vec(&restored).unwrap(), legacy);
        }
    }
}

#[test]
#[ignore = "snapshot size measurement"]
fn report_sizes() {
    for count in [0, 1, 32, 4096, 65536] {
        for shape in ["empty", "chain", "fanout"] {
            let nodes = fixture(count, shape);
            println!(
                "SIZE {{\"nodes\":{count},\"shape\":\"{shape}\",\"json\":{},\"binary\":{}}}",
                serde_json::to_vec(&nodes).unwrap().len(),
                encode(&nodes).unwrap().len()
            );
        }
    }
}
