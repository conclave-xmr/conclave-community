#![cfg(feature = "web")]
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]
include!("support/spend.rs");
#[path = "support/airgap.rs"]
mod airgap;

// Only the daemon dependencies are doubles. Playwright launches both Cargo
// binaries in their private data directories and talks to them over HTTP.
#[tokio::test]
#[ignore = "requires Playwright and Chrome, run npm run test:e2e in web/"]
async fn embedded_browser() {
    let output = tempfile::tempdir().unwrap();
    let mut runner = tokio::process::Command::new("node");
    runner
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../web"))
        .args(["node_modules/@playwright/test/cli.js", "test"])
        .env("CV_BIN", env!("CARGO_BIN_EXE_cv"))
        .env("CONCLAVE_BIN", env!("CARGO_BIN_EXE_conclave"))
        .env("CV_ADDRESS", MAINNET_DEST_ADDR_1)
        .env("CV_TEST_OUTPUT", output.path());
    let clock = TestClock::new(BASE_NOW_MS);
    let mut nodes = Vec::new();
    let transport = MockTransportFactory::new(MockBus::default());
    let offline = tempfile::tempdir().unwrap();
    let mut disconnected = Vec::new();
    for (seat, name) in ["A", "B"].iter().enumerate() {
        let wallet = MockWallet::new(MAINNET_VAULT_ADDR.into(), 2, 2, seat);
        let node = DaemonHandle::start_with_clock(
            Network::Mainnet,
            wallet,
            transport.clone(),
            clock.clone(),
        )
        .await;
        runner.env(format!("CV_ROOT_ONLINE_{name}"), node.data_dir());
        nodes.push(node);
        let root = offline.path().join(name);
        disconnected.push(airgap::start(&airgap::config(&root)).await);
        runner.env(format!("CV_ROOT_OFFLINE_{name}"), root);
    }
    // Move both clocks into the first fallback slot after inspection.
    let advance = offline.path().join("advance");
    runner.env("CV_ADVANCE", &advance);
    let tick = tokio::spawn(async move {
        while !advance.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        clock.advance_ms(15_000);
    });
    let result = runner.status().await;
    tick.abort();
    for node in disconnected {
        airgap::stop(node).await;
    }
    for node in nodes {
        node.stop().await;
    }
    assert!(result.unwrap().success());
}
