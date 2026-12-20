#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::process::{Command, Output, Stdio};
use conclave::amount::parse_xmr;
use conclave::cli::resolve_vault;
use conclave::ipc::{TransportStatusSummary, VaultPhaseSummary, VaultSummary};
use conclave_crypto::invite::InviteParams;
include!("support/spend.rs");

async fn run_bin(bin: &'static str, data_dir: &Path, args: &[&str], stdin_data: Option<&str>) -> Output {
    let data_dir = data_dir.to_path_buf();
    let owned_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let stdin_owned = stdin_data.map(str::to_string);
    tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        cmd.env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("CONCLAVE_DATA_DIR", &data_dir)
            .args(&owned_args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if stdin_owned.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        let mut child = cmd.spawn().expect("spawn cli binary");
        if let Some(input) = stdin_owned {
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(input.as_bytes()).unwrap();
            }
        }
        child.wait_with_output().expect("wait cli binary")
    })
    .await
    .unwrap()
}

fn conclave_bin() -> &'static str {
    env!("CARGO_BIN_EXE_conclave")
}

fn cv_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cv")
}

fn make_summary(vault_id: [u8; 32], name: Option<&str>) -> VaultSummary {
    VaultSummary {
        vault_id,
        name: name.map(str::to_string),
        network: Network::Mainnet,
        threshold_m: 2,
        total_n: 3,
        phase: VaultPhaseSummary::Joining,
        current_epoch: 0,
        balance_piconero: None,
        unlocked_balance_piconero: None,
        pending_actions: 0,
        transport_status: TransportStatusSummary::Online,
        halted_pending_recovery: false,
    }
}

#[test]
fn amount_and_vault_selection_helpers() {
    assert_eq!(parse_xmr("0.000000000001").unwrap(), 1);
    assert_eq!(parse_xmr("1").unwrap(), 1_000_000_000_000);
    assert_eq!(parse_xmr("12.345678901234").unwrap(), 12_345_678_901_234);
    assert_eq!(parse_xmr("18446744.073709551615").unwrap(), u64::MAX);
    assert!(parse_xmr("0").is_err());
    assert!(parse_xmr("0.000000000000").is_err());
    assert!(parse_xmr("0.0000000000001").is_err()); // 13 decimal places
    assert!(parse_xmr("18446744.073709551616").is_err()); // overflow
    assert!(parse_xmr("-1").is_err());
    assert!(parse_xmr("1.").is_err());
    assert!(parse_xmr(".5").is_err());

    let v1 = [0xAA; 32];
    let v2 = [0xAB; 32];
    let vaults = vec![make_summary(v1, Some("alpha")), make_summary(v2, Some("beta"))];
    assert_eq!(resolve_vault(None, &vaults[..1]).unwrap(), v1);
    assert!(resolve_vault(None, &vaults).is_err());
    assert_eq!(resolve_vault(Some("alpha"), &vaults).unwrap(), v1);
    assert_eq!(resolve_vault(Some("aa"), &vaults).unwrap(), v1);
    assert_eq!(resolve_vault(Some("ab"), &vaults).unwrap(), v2);
    assert!(resolve_vault(Some("a"), &vaults).is_err());
    assert!(resolve_vault(Some("unknown"), &vaults).is_err());
}

#[tokio::test]
async fn cli_parity() {
    // 1. Help tree parity between `conclave` and `cv`.
    let temp = tempfile::tempdir().unwrap();
    let help_conclave = run_bin(conclave_bin(), temp.path(), &["--help"], None).await;
    let help_cv = run_bin(cv_bin(), temp.path(), &["--help"], None).await;
    assert_eq!(help_conclave.status.code(), Some(0));
    assert_eq!(help_cv.status.code(), Some(0));
    let h1 = String::from_utf8_lossy(&help_conclave.stdout).replace("Usage: conclave ", "Usage: <BIN> ");
    let h2 = String::from_utf8_lossy(&help_cv.stdout).replace("Usage: cv ", "Usage: <BIN> ");
    assert_eq!(h1, h2, "command tree must match between conclave and cv");
    for sub in [
        "init", "join", "list", "status", "sync", "propose", "inspect", "approve", "reject",
        "cancel", "daemon", "audit",
    ] {
        assert!(h1.contains(sub), "help missing subcommand {sub}");
    }

    // 2. Invalid CLI args return exit code 1 on both binaries.
    for bin in [conclave_bin(), cv_bin()] {
        let bad = run_bin(bin, temp.path(), &["--unknown-flag"], None).await;
        assert_eq!(bad.status.code(), Some(1));
    }

    // 3. Spin up 1-of-1 vault daemon for parity, init QR/URI/token, private stdin join, status, audit, and exit codes 0..=4.
    let bus = MockBus::default();
    let tf = MockTransportFactory::new(bus.clone());
    let wallet = MockWallet::new(MAINNET_VAULT_ADDR.into(), 1, 1, 0);
    let d1 = DaemonHandle::start(Network::Mainnet, wallet.clone(), tf.clone()).await;

    // `conclave init` human output shows URI, compact token, and terminal QR.
    let init_out = run_bin(
        conclave_bin(),
        d1.data_dir(),
        &[
            "init",
            "--name",
            "treasury",
            "--threshold",
            "1",
            "--total",
            "1",
            "--network",
            "mainnet",
        ],
        None,
    )
    .await;
    assert_eq!(init_out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&init_out.stderr));
    let init_stdout = String::from_utf8_lossy(&init_out.stdout);
    assert!(init_stdout.contains("conclave://join?"));
    assert!(init_stdout.contains("cv1"));
    assert!(init_stdout.contains('█') || init_stdout.contains('▄') || init_stdout.contains('▀'));

    // `cv init --json` creates a second vault.
    let init_json_out = run_bin(
        cv_bin(),
        d1.data_dir(),
        &[
            "init",
            "--name",
            "ops",
            "--threshold",
            "1",
            "--total",
            "1",
            "--network",
            "mainnet",
            "--json",
        ],
        None,
    )
    .await;
    assert_eq!(init_json_out.status.code(), Some(0));
    let init_val: serde_json::Value = serde_json::from_slice(&init_json_out.stdout).unwrap();
    assert_eq!(init_val["name"], "ops");
    assert!(init_val["invite_uri"].as_str().unwrap().starts_with("conclave://join?"));
    assert!(init_val["invite_token"].as_str().unwrap().starts_with("cv1"));
    let ops_id = init_val["vault_id"].as_str().unwrap().to_string();

    // `cv list` and `conclave list --json` see both vaults.
    let list_human = run_bin(conclave_bin(), d1.data_dir(), &["list"], None).await;
    assert_eq!(list_human.status.code(), Some(0));
    let list_text = String::from_utf8_lossy(&list_human.stdout);
    assert!(list_text.contains("treasury"));
    assert!(list_text.contains("ops"));

    let list_json = run_bin(cv_bin(), d1.data_dir(), &["list", "--json"], None).await;
    assert_eq!(list_json.status.code(), Some(0));
    let list_val: serde_json::Value = serde_json::from_slice(&list_json.stdout).unwrap();
    assert_eq!(list_val["vaults"].as_array().unwrap().len(), 2);

    // Ambiguous selection (no --vault when 2 vaults exist) -> exit code 1.
    let ambig = run_bin(cv_bin(), d1.data_dir(), &["status"], None).await;
    assert_eq!(ambig.status.code(), Some(1));

    // Selection by name and by unique ID prefix.
    let st_name = run_bin(
        conclave_bin(),
        d1.data_dir(),
        &["status", "--vault", "treasury", "--verify-roster"],
        None,
    )
    .await;
    assert_eq!(st_name.status.code(), Some(0));
    let st_text = String::from_utf8_lossy(&st_name.stdout);
    assert!(st_text.contains(MAINNET_VAULT_ADDR));
    assert!(st_text.split('-').count() >= 6);

    let prefix = &ops_id[..8];
    let st_prefix = run_bin(
        cv_bin(),
        d1.data_dir(),
        &["status", "--vault", prefix, "--json"],
        None,
    )
    .await;
    assert_eq!(st_prefix.status.code(), Some(0));
    let st_json: serde_json::Value = serde_json::from_slice(&st_prefix.stdout).unwrap();
    assert_eq!(st_json["primary_address"], MAINNET_VAULT_ADDR);
    assert!(st_json["sas_words"].as_str().unwrap().split('-').count() == 6);

    // `sync --wait`
    let sync_out = run_bin(
        cv_bin(),
        d1.data_dir(),
        &["sync", "--vault", "ops", "--wait"],
        None,
    )
    .await;
    assert_eq!(sync_out.status.code(), Some(0));

    // Precondition not ready (exit code 4): `approve` when no proposal exists.
    let no_prop = run_bin(
        cv_bin(),
        d1.data_dir(),
        &["approve", "--vault", "ops"],
        None,
    )
    .await;
    assert_eq!(no_prop.status.code(), Some(4));

    // Audit check (exit code 0).
    let audit_out = run_bin(
        conclave_bin(),
        d1.data_dir(),
        &["audit", "--vault", "ops", "--json"],
        None,
    )
    .await;
    assert_eq!(audit_out.status.code(), Some(0));
    let audit_val: serde_json::Value = serde_json::from_slice(&audit_out.stdout).unwrap();
    assert_eq!(audit_val["chain_valid"], true);

    // Private stdin invite join (`join -` and omitted arg via stdin) with a synthetic invite.
    let synthetic_invite = InviteParams {
        version: 1,
        network: Network::Mainnet,
        threshold_m: 1,
        total_n: 2,
        room_seed: [0x77; 32],
        relay_urls: vec!["ws://127.0.0.1:7777".into()],
        name: Some("synth-room".into()),
        airgap_only: false,
    };
    let synth_uri = synthetic_invite.to_uri().unwrap();
    let d2 = DaemonHandle::start(
        Network::Mainnet,
        MockWallet::new(MAINNET_VAULT_ADDR.into(), 1, 2, 1),
        tf.clone(),
    )
    .await;
    let join_stdin = run_bin(
        cv_bin(),
        d2.data_dir(),
        &["join", "-", "--alias", "bob"],
        Some(&format!("{synth_uri}\n")),
    )
    .await;
    assert_eq!(
        join_stdin.status.code(),
        Some(0),
        "join via stdin failed: {}",
        String::from_utf8_lossy(&join_stdin.stderr)
    );
    // Synthetic invite must not leak into stderr or stdout.
    assert!(!String::from_utf8_lossy(&join_stdin.stderr).contains(&synth_uri));
    assert!(!String::from_utf8_lossy(&join_stdin.stdout).contains(&synth_uri));

    // Omitted invite reads from piped stdin.
    let synthetic_invite_2 = InviteParams {
        room_seed: [0x78; 32],
        ..synthetic_invite.clone()
    };
    let synth_cv1 = synthetic_invite_2.to_bech32m().unwrap();
    let join_piped = run_bin(
        conclave_bin(),
        d2.data_dir(),
        &["join", "--alias", "bob2"],
        Some(&format!("{synth_cv1}\n")),
    )
    .await;
    assert_eq!(join_piped.status.code(), Some(0));

    // Exit code 3 (network/Tor unreachable) when publish fails on join/propose with peers.
    tf.fail_publish.store(true, Ordering::SeqCst);
    let synthetic_invite_3 = InviteParams {
        room_seed: [0x79; 32],
        ..synthetic_invite
    };
    let synth_uri_3 = synthetic_invite_3.to_uri().unwrap();
    let net_err = run_bin(
        cv_bin(),
        d2.data_dir(),
        &["join", "-", "--alias", "bob3"],
        Some(&format!("{synth_uri_3}\n")),
    )
    .await;
    assert_eq!(
        net_err.status.code(),
        Some(3),
        "expected exit code 3, got {:?}, stderr={}",
        net_err.status.code(),
        String::from_utf8_lossy(&net_err.stderr)
    );

    // Exit code 2 (verification failure) when describe_transfer mismatches.
    tf.fail_publish.store(false, Ordering::SeqCst);
    wallet.inner.lock().unwrap().tamper_mode = DescribeTamperMode::TamperRecipient;
    let ver_err = run_bin(
        cv_bin(),
        d1.data_dir(),
        &[
            "propose",
            "--vault",
            "ops",
            "--to",
            MAINNET_DEST_ADDR_1,
            "--amount",
            "0.5",
        ],
        None,
    )
    .await;
    assert_eq!(
        ver_err.status.code(),
        Some(2),
        "expected exit code 2, got {:?}, stderr={}",
        ver_err.status.code(),
        String::from_utf8_lossy(&ver_err.stderr)
    );

    d2.stop().await;
    d1.stop().await;
}

#[tokio::test]
async fn cli_spend() {
    let bus = MockBus::default();
    let tf = MockTransportFactory::new(bus.clone());

    let w0 = MockWallet::new(MAINNET_VAULT_ADDR.into(), 2, 3, 0);
    let w1 = MockWallet::new(MAINNET_VAULT_ADDR.into(), 2, 3, 1);
    let w2 = MockWallet::new(MAINNET_VAULT_ADDR.into(), 2, 3, 2);

    let clock = TestClock::new(BASE_NOW_MS);
    let d0 = DaemonHandle::start_with_clock(Network::Mainnet, w0.clone(), tf.clone(), clock.clone()).await;
    let d1 = DaemonHandle::start_with_clock(Network::Mainnet, w1.clone(), tf.clone(), clock.clone()).await;
    let d2 = DaemonHandle::start_with_clock(Network::Mainnet, w2.clone(), tf.clone(), clock.clone()).await;

    // Form 2-of-3 vault across 3 independent daemons via CLI.
    let init_out = run_bin(
        conclave_bin(),
        d0.data_dir(),
        &[
            "init",
            "--name",
            "vault2of3",
            "--threshold",
            "2",
            "--total",
            "3",
            "--network",
            "mainnet",
            "--alias",
            "alice",
            "--json",
        ],
        None,
    )
    .await;
    assert_eq!(init_out.status.code(), Some(0));
    let init_json: serde_json::Value = serde_json::from_slice(&init_out.stdout).unwrap();
    let invite_uri = init_json["invite_uri"].as_str().unwrap().to_string();

    let j1 = run_bin(
        cv_bin(),
        d1.data_dir(),
        &["join", "-", "--alias", "bob"],
        Some(&invite_uri),
    )
    .await;
    assert_eq!(j1.status.code(), Some(0));

    let j2 = run_bin(
        cv_bin(),
        d2.data_dir(),
        &["join", "-", "--alias", "carol"],
        Some(&invite_uri),
    )
    .await;
    assert_eq!(j2.status.code(), Some(0));

    // Wait until all 3 daemons reach Active Ready with 2 synced peers.
    for dir in [d0.data_dir(), d1.data_dir(), d2.data_dir()] {
        let mut ready = false;
        for _ in 0..160 {
            let st = run_bin(cv_bin(), dir, &["status", "--json"], None).await;
            if st.status.code() == Some(0) {
                let v: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
                if v["phase"]["phase"] == "active"
                    && v["phase"]["substate"]["substate"] == "ready"
                    && v["synced_peers_count"].as_u64() == Some(2)
                {
                    ready = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(ready, "node failed to reach Active Ready with 2 synced peers");
    }

    // 1. Amount validation checks: excess precision, overflow, wrong-network checksums.
    let excess_prec = run_bin(
        cv_bin(),
        d0.data_dir(),
        &[
            "propose",
            "--to",
            MAINNET_DEST_ADDR_1,
            "--amount",
            "0.0000000000001",
        ],
        None,
    )
    .await;
    assert_eq!(excess_prec.status.code(), Some(1));

    let overflow = run_bin(
        cv_bin(),
        d0.data_dir(),
        &[
            "propose",
            "--to",
            MAINNET_DEST_ADDR_1,
            "--amount",
            "18446744.073709551616",
        ],
        None,
    )
    .await;
    assert_eq!(overflow.status.code(), Some(1));

    // Stagenet address (prefix 24) on Mainnet vault -> rejected with exit code 1.
    let stagenet_addr = encode_monero_base58_address(24, 0x11, 0x22);
    let wrong_net = run_bin(
        cv_bin(),
        d0.data_dir(),
        &["propose", "--to", &stagenet_addr, "--amount", "0.1"],
        None,
    )
    .await;
    assert_eq!(wrong_net.status.code(), Some(1));

    // Corrupted mainnet checksum -> rejected with exit code 1.
    let mut bad_checksum = MAINNET_DEST_ADDR_1.to_string();
    let replacement = if bad_checksum.ends_with('A') { 'B' } else { 'A' };
    bad_checksum.pop();
    bad_checksum.push(replacement);
    let bad_chk_res = run_bin(
        cv_bin(),
        d0.data_dir(),
        &["propose", "--to", &bad_checksum, "--amount", "0.1"],
        None,
    )
    .await;
    assert_eq!(bad_chk_res.status.code(), Some(1));

    // 2. Propose with 0.000000000001 AND duplicate destination outputs in order.
    let prop_out = run_bin(
        cv_bin(),
        d0.data_dir(),
        &[
            "propose",
            "--to",
            MAINNET_DEST_ADDR_1,
            "--amount",
            "0.000000000001",
            "--to",
            MAINNET_DEST_ADDR_1,
            "--amount",
            "0.000000000002",
            "--memo",
            "pico-dup-test",
            "--json",
        ],
        None,
    )
    .await;
    assert_eq!(
        prop_out.status.code(),
        Some(0),
        "propose failed: {}",
        String::from_utf8_lossy(&prop_out.stderr)
    );

    // Wait for d1 & d2 to verify the proposal.
    for dir in [d1.data_dir(), d2.data_dir()] {
        let mut has_prop = false;
        for _ in 0..100 {
            let st = run_bin(cv_bin(), dir, &["status", "--json"], None).await;
            let v: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
            if v["active_proposal"].is_object() {
                has_prop = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(has_prop, "peer did not observe active_proposal");
    }

    // 3. Inspect on d1 verifies duplicate destinations & 1 piconero locally.
    let insp_d1 = run_bin(cv_bin(), d1.data_dir(), &["inspect", "--json"], None).await;
    assert_eq!(insp_d1.status.code(), Some(0));
    let insp_val: serde_json::Value = serde_json::from_slice(&insp_d1.stdout).unwrap();
    assert_eq!(insp_val["verified_locally"], true);
    let recips = insp_val["recipients"].as_array().unwrap();
    assert_eq!(recips.len(), 2);
    assert_eq!(recips[0][1], 1);
    assert_eq!(recips[1][1], 2);

    // Mismatched display on d2 (tampered describe_transfer) fails inspect AND approve with exit code 2.
    w2.inner.lock().unwrap().tamper_mode = DescribeTamperMode::TamperRecipient;
    let bad_insp = run_bin(cv_bin(), d2.data_dir(), &["inspect"], None).await;
    assert_eq!(bad_insp.status.code(), Some(2));
    let bad_app = run_bin(cv_bin(), d2.data_dir(), &["approve"], None).await;
    assert_eq!(bad_app.status.code(), Some(2));
    w2.inner.lock().unwrap().tamper_mode = DescribeTamperMode::None;

    // 4. Reject quorum (2-of-3: N - M + 1 = 2 rejections abort epoch 1 -> epoch 2).
    let r1 = run_bin(
        cv_bin(),
        d1.data_dir(),
        &["reject", "--reason", "wrong fee"],
        None,
    )
    .await;
    assert_eq!(r1.status.code(), Some(0));
    let r2 = run_bin(
        cv_bin(),
        d2.data_dir(),
        &["reject", "--reason", "abort"],
        None,
    )
    .await;
    assert_eq!(r2.status.code(), Some(0));

    // Wait for epoch 2 Syncing -> Ready on all 3 nodes.
    for dir in [d0.data_dir(), d1.data_dir(), d2.data_dir()] {
        let mut ready_ep2 = false;
        for _ in 0..120 {
            let st = run_bin(cv_bin(), dir, &["status", "--json"], None).await;
            let v: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
            if v["phase"]["epoch"] == 2 && v["phase"]["substate"]["substate"] == "ready" {
                ready_ep2 = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(ready_ep2, "vault did not advance to epoch 2 Ready after reject quorum");
    }

    // 5. Ambiguous proposal test (two concurrent proposals in epoch 2) + cancel failure after step 1.
    // Propose from d0 and d1 concurrently before frames flush to test competing proposals.
    *bus.paused.lock().unwrap() = Some(Vec::new());
    let (p0, p1) = tokio::join!(
        run_bin(
            cv_bin(),
            d0.data_dir(),
            &["propose", "--to", MAINNET_DEST_ADDR_1, "--amount", "1.0", "--json"],
            None,
        ),
        run_bin(
            cv_bin(),
            d1.data_dir(),
            &["propose", "--to", MAINNET_DEST_ADDR_2, "--amount", "2.0", "--json"],
            None,
        )
    );
    for frame in bus.paused.lock().unwrap().take().unwrap() {
        bus.deliver(frame);
    }
    assert_eq!(p0.status.code(), Some(0));
    assert_eq!(p1.status.code(), Some(0));

    // Wait until d2 sees competing (2 proposals) in Proposed.
    let mut active_pid = None;
    let mut active_proposer_seat = None;
    for _ in 0..120 {
        let st = run_bin(cv_bin(), d2.data_dir(), &["status", "--json"], None).await;
        let v: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
        if v["phase"]["substate"]["competing_count"].as_u64().unwrap_or(0) >= 1 {
            active_pid = v["active_proposal"]["proposal_id"].as_str().map(str::to_string);
            active_proposer_seat = v["active_proposal"]["proposer"].as_u64();
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let active_pid = active_pid.expect("d2 should see competing proposal");

    // Inspect without proposal_id is ambiguous (exit code 1).
    let ambig_insp = run_bin(cv_bin(), d2.data_dir(), &["inspect"], None).await;
    assert_eq!(ambig_insp.status.code(), Some(1));

    // Inspect with explicit proposal_id succeeds (exit code 0).
    let exp_insp = run_bin(cv_bin(), d2.data_dir(), &["inspect", &active_pid], None).await;
    assert_eq!(exp_insp.status.code(), Some(0));

    // Proposer of winning active proposal cancels at step 1 -> succeeds (exit code 0) and advances to epoch 3.
    let mut cancelled_ok = false;
    for dir in [d0.data_dir(), d1.data_dir()] {
        let st = run_bin(cv_bin(), dir, &["status", "--json"], None).await;
        let v: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
        if v["local_index"].as_u64() == active_proposer_seat {
            let c_res = run_bin(cv_bin(), dir, &["cancel", &active_pid], None).await;
            assert_eq!(c_res.status.code(), Some(0));
            cancelled_ok = true;
            break;
        }
    }
    assert!(cancelled_ok, "active proposer did not cancel at step 1");

    // Wait for epoch 3 Ready across all 3 nodes.
    for dir in [d0.data_dir(), d1.data_dir(), d2.data_dir()] {
        let mut ready_ep3 = false;
        for _ in 0..120 {
            let st = run_bin(cv_bin(), dir, &["status", "--json"], None).await;
            let v: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
            if v["phase"]["epoch"] == 3 && v["phase"]["substate"]["substate"] == "ready" {
                ready_ep3 = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(ready_ep3, "vault did not reach epoch 3 Ready");
    }

    // Epoch 3: Single proposal from d0, approved by d1 & d2 -> lease holder signs step 2 and submits;
    // trying to cancel after step 1 fails with exit code 4.
    let p3_out = run_bin(
        cv_bin(),
        d0.data_dir(),
        &["propose", "--to", MAINNET_DEST_ADDR_1, "--amount", "1.0", "--json"],
        None,
    )
    .await;
    assert_eq!(p3_out.status.code(), Some(0));
    let p3_val: serde_json::Value = serde_json::from_slice(&p3_out.stdout).unwrap();
    let p3_id = p3_val["active_proposal"]["proposal_id"]
        .as_str()
        .unwrap()
        .to_string();

    for dir in [d1.data_dir(), d2.data_dir()] {
        let mut seen = false;
        for _ in 0..100 {
            let st = run_bin(cv_bin(), dir, &["status", "--json"], None).await;
            let v: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
            if v["active_proposal"].is_object() {
                seen = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(seen);
        let app = run_bin(cv_bin(), dir, &["approve", &p3_id], None).await;
        assert_eq!(app.status.code(), Some(0));
    }

    // Advance virtual clock past the 10s clock-skew guard so fallback slot 0 engages.
    clock.advance_ms(15_000);

    // Wait for step > 1 or epoch >= 4 across nodes.
    let mut advanced = false;
    for _ in 0..120 {
        let st = run_bin(cv_bin(), d0.data_dir(), &["status", "--json"], None).await;
        let v: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
        let epoch = v["phase"]["epoch"].as_u64().unwrap_or(0);
        let step = v["active_proposal"]["baton_step"].as_u64().unwrap_or(1);
        if epoch >= 4 || step > 1 {
            advanced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(advanced);

    // Cancel by proposer now fails with exit code 4 (precondition not ready).
    let cancel_late = run_bin(cv_bin(), d0.data_dir(), &["cancel", &p3_id], None).await;
    assert_eq!(cancel_late.status.code(), Some(4));

    // Wait for epoch 4 Ready before testing sweep.
    for dir in [d0.data_dir(), d1.data_dir(), d2.data_dir()] {
        let mut ready_ep4 = false;
        for _ in 0..120 {
            let st = run_bin(cv_bin(), dir, &["status", "--json"], None).await;
            let v: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
            if v["phase"]["epoch"] == 4 && v["phase"]["substate"]["substate"] == "ready" {
                ready_ep4 = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(ready_ep4, "vault did not reach epoch 4 Ready");
    }

    // 6. Valid sweep in epoch 4: d1 sweeps, d2 inspects & approves -> advances to epoch 5.
    let sweep_ok = run_bin(
        cv_bin(),
        d1.data_dir(),
        &["propose", "--to", MAINNET_DEST_ADDR_1, "--sweep-all", "--json"],
        None,
    )
    .await;
    assert_eq!(
        sweep_ok.status.code(),
        Some(0),
        "valid sweep failed: {}",
        String::from_utf8_lossy(&sweep_ok.stderr)
    );

    let mut sweep_seen = false;
    for _ in 0..100 {
        let insp = run_bin(cv_bin(), d2.data_dir(), &["inspect", "--json"], None).await;
        if insp.status.code() == Some(0) {
            let v: serde_json::Value = serde_json::from_slice(&insp.stdout).unwrap();
            assert_eq!(v["recipients"][0][0], MAINNET_DEST_ADDR_1);
            assert!(v["recipients"][0][1].as_u64().unwrap() > 0);
            assert_eq!(v["change_amount"], 0);
            sweep_seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(sweep_seen, "d2 did not inspect sweep proposal");

    let app_sweep_d2 = run_bin(cv_bin(), d2.data_dir(), &["approve"], None).await;
    assert_eq!(app_sweep_d2.status.code(), Some(0));
    // Also wait for d0 to see the sweep proposal and approve so slot 0 signs regardless of seat order.
    let mut d0_saw_sweep = false;
    for _ in 0..100 {
        let insp = run_bin(cv_bin(), d0.data_dir(), &["inspect", "--json"], None).await;
        if insp.status.code() == Some(0) {
            d0_saw_sweep = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(d0_saw_sweep, "d0 did not inspect sweep proposal");
    let app_sweep_d0 = run_bin(cv_bin(), d0.data_dir(), &["approve"], None).await;
    assert_eq!(app_sweep_d0.status.code(), Some(0));
    clock.advance_ms(15_000);

    for dir in [d0.data_dir(), d1.data_dir(), d2.data_dir()] {
        let mut ready_ep5 = false;
        for _ in 0..120 {
            let st = run_bin(cv_bin(), dir, &["status", "--json"], None).await;
            let v: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
            if v["phase"]["epoch"] == 5 && v["phase"]["substate"]["substate"] == "ready" {
                ready_ep5 = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(ready_ep5, "vault did not reach epoch 5 Ready");
    }

    // 7. Sweep with foreign change (on d0) -> rejected with exit code 2.
    w0.inner.lock().unwrap().sweep_foreign_change = true;
    let sweep_foreign = run_bin(
        cv_bin(),
        d0.data_dir(),
        &["propose", "--to", MAINNET_DEST_ADDR_1, "--sweep-all"],
        None,
    )
    .await;
    assert_eq!(sweep_foreign.status.code(), Some(2));
    w0.inner.lock().unwrap().sweep_foreign_change = false;
    for command in ["status", "audit"] {
        let out = run_bin(cv_bin(), d0.data_dir(), &["--json", command], None).await;
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["recovery"]["operation"], "construction");
        let epoch = report["recovery"]["epoch"].as_u64().unwrap();
        let human = run_bin(cv_bin(), d0.data_dir(), &[command], None).await;
        assert!(String::from_utf8_lossy(&human.stdout).contains(&format!(
            "HaltedPendingRecovery epoch {epoch} (construction)"
        )));
    }

    // 8. Sweep with multiple descriptions (on d1) -> rejected with exit code 2.
    w1.inner.lock().unwrap().sweep_multiple_desc = true;
    let sweep_multi = run_bin(
        cv_bin(),
        d1.data_dir(),
        &["propose", "--to", MAINNET_DEST_ADDR_1, "--sweep-all"],
        None,
    )
    .await;
    assert_eq!(sweep_multi.status.code(), Some(2));
    w1.inner.lock().unwrap().sweep_multiple_desc = false;

    d2.stop().await;
    d1.stop().await;
    d0.stop().await;
}
