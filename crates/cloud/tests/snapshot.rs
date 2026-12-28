#[allow(dead_code)]
mod common;
use common::*;

#[tokio::test]
async fn repeated_reads_observe_grants_and_revocation_from_another_connection() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shared.db");
    let reader = open(&path, Default::default());
    let writer = open(&path, Default::default());
    assert!(!reader.authorized().unwrap());
    login(&writer).await;
    assert!(reader.authorized().unwrap());
    assert!(reader.authorized().unwrap());
    writer.disconnect().unwrap();
    assert!(!reader.authorized().unwrap());
}
