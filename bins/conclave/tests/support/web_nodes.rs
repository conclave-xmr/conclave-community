type Node = (MockWallet, DaemonHandle, http::Client);
async fn ready_nodes(threshold: u16, total: u16) -> (Vec<Node>, String, MockTransportFactory) {
    ready_with_clock(threshold, total, TestClock::new(BASE_NOW_MS)).await
}
async fn ready_with_clock(
    threshold: u16,
    total: u16,
    clock: TestClock,
) -> (Vec<Node>, String, MockTransportFactory) {
    let tf = MockTransportFactory::new(MockBus::default());
    let mut nodes = vec![];
    for seat in 0..usize::from(total) {
        let w = MockWallet::new(MAINNET_VAULT_ADDR.into(), threshold, total, seat);
        let d =
            DaemonHandle::start_with_clock(Network::Mainnet, w.clone(), tf.clone(), clock.clone())
                .await;
        let c = http::Client::connect(d.data_dir()).await;
        nodes.push((w, d, c));
    }
    let a = &nodes[0].2;
    let init = a
        .call(
            "/api/vaults/init",
            Some(json!({"alias":"a","network":"mainnet","threshold_m":threshold,"total_n":total})),
            200,
        )
        .await
        .1;
    let id = init["vault_id"].as_str().unwrap();
    let status = format!("/api/vaults/{id}/status");
    for (i, (_, _, client)) in nodes.iter().enumerate().skip(1) {
        let alias = format!("peer-{i}");
        client
            .call(
                "/api/vaults/join",
                Some(json!({"alias":alias,"invite":init["invite"]})),
                200,
            )
            .await;
    }
    for (_, _, c) in &nodes {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if c.call(&status, None, 200).await.1["synced_peers_count"] == total - 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();
    }
    (nodes, id.to_owned(), tf)
}
