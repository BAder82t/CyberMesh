#![no_main]
//! What a classic RFC 6962 log answers: the JSON bodies of `get-sth`, `get-entries`,
//! `get-proof-by-hash` and `get-sth-consistency`, and the binary `MerkleTreeLeaf`.
use cybermesh_ct::names::certificate_names;
use cybermesh_ct::rfc6962::{
    parse_consistency, parse_entries, parse_leaf_input, parse_proof, parse_sth,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_sth(data);
    let _ = parse_proof(data);
    let _ = parse_consistency(data);
    let leaf = |bytes: &[u8]| {
        if let Ok(e) = parse_leaf_input(7, bytes) {
            assert_eq!(e.index, 7);
            assert!(!e.der.is_empty() && e.der.len() < bytes.len());
            let _ = certificate_names(&e);
        }
    };
    for l in parse_entries(data).into_iter().flatten() {
        leaf(&l);
    }
    // Base64 in JSON is hard to reach by mutation, so the leaf parser also gets the input as is.
    leaf(data);
});
