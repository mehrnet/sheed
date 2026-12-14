//! Property tests for untrusted node configuration input.

use proptest::prelude::*;
use sheed::node::config::Config;
use tempfile::TempDir;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn arbitrary_config_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..=8192)) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("sheed-node.toml");
        std::fs::write(&path, bytes).unwrap();
        let _ = Config::load(&path);
    }

    #[test]
    fn serialized_default_config_roundtrips(_seed in any::<u64>()) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("sheed-node.toml");
        let config = Config::default();
        std::fs::write(&path, config.to_toml().unwrap()).unwrap();
        let loaded = Config::load(&path).unwrap();
        assert_eq!(loaded.node.name, config.node.name);
        assert_eq!(loaded.data_plane.kind, config.data_plane.kind);
    }
}
