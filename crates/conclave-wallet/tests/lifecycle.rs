#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use conclave_core::types::Network;
use conclave_wallet::backend::WalletError;
use conclave_wallet::rpc_driver::RpcClient;
use conclave_wallet::supervisor::{RpcWallet, WalletConfig};
use md5::{Digest, Md5};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;
use zeroize::Zeroizing;

fn md5_hex(input: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn parse_digest_auth(header: &str) -> Option<std::collections::BTreeMap<String, String>> {
    let rest = header.strip_prefix("Digest ")?;
    let mut map = std::collections::BTreeMap::new();
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key = rest[key_start..i].trim().to_ascii_lowercase();
        i += 1;
        while i < bytes.len() && bytes[i] == b' ' {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut out = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                }
                out.push(bytes[i] as char);
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
            out
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            rest[val_start..i].trim().to_string()
        };
        map.insert(key, val);
    }
    Some(map)
}

fn verify_digest_header(
    header: &str,
    expected_user: &str,
    expected_pass: &str,
    expected_realm: &str,
    expected_nonce: &str,
    expected_nc: &str,
) -> Option<String> {
    let params = parse_digest_auth(header)?;
    if params.get("username")?.as_str() != expected_user {
        return None;
    }
    if params.get("realm")?.as_str() != expected_realm {
        return None;
    }
    if params.get("nonce")?.as_str() != expected_nonce {
        return None;
    }
    if params.get("nc")?.as_str() != expected_nc {
        return None;
    }
    if params.get("qop")?.as_str() != "auth" {
        return None;
    }
    let uri = params.get("uri")?;
    let cnonce = params.get("cnonce")?;
    if cnonce.is_empty() {
        return None;
    }
    let ha1 = md5_hex(&format!("{expected_user}:{expected_realm}:{expected_pass}"));
    let ha2 = md5_hex(&format!("POST:{uri}"));
    let expected_resp = md5_hex(&format!(
        "{ha1}:{expected_nonce}:{expected_nc}:{cnonce}:auth:{ha2}"
    ));
    if params.get("response")?.as_str() == expected_resp {
        Some(cnonce.clone())
    } else {
        None
    }
}

struct HttpRequest {
    method: String,
    path: String,
    headers: std::collections::BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_request(stream: &mut TcpStream) -> Option<HttpRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 1024];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let head = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts.next()?.to_string();
    let path = req_parts.next()?.to_string();
    let mut headers = std::collections::BTreeMap::new();
    let mut content_length = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_length = val.parse().ok()?;
            }
            headers.insert(key, val);
        }
    }
    while buf.len() < header_end + content_length {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[header_end..header_end + content_length].to_vec();
    Some(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
}

#[tokio::test]
async fn lifecycle_digest() {
    let realm = "monero-rpc";
    let user = "conclave";
    let pass = Zeroizing::new("super-secret-rpc-pass".to_string());

    // 1. 401 challenge + fresh nonce handling + incremental nc / cnonce
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pass_srv = pass.clone();

        let server = tokio::spawn(async move {
            let mut seen_cnonces = BTreeSet::new();

            // Request 1a: unauthenticated -> 401 with nonce1
            let (mut s, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut s).await.unwrap();
            assert_eq!(req.method, "POST");
            assert_eq!(req.path, "/json_rpc");
            assert!(!req.headers.contains_key("authorization"));
            write_http_response(
                &mut s,
                "401 Unauthorized",
                &[(
                    "WWW-Authenticate",
                    r#"Digest realm="monero-rpc", nonce="nonce1", qop="auth", algorithm=MD5, stale="false""#,
                )],
                b"",
            )
            .await;

            // Request 1b: authenticated with nonce1, nc=00000001 -> 200 OK
            let (mut s, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut s).await.unwrap();
            let auth = req.headers.get("authorization").unwrap();
            let cnonce1 =
                verify_digest_header(auth, user, &pass_srv, realm, "nonce1", "00000001").unwrap();
            assert!(seen_cnonces.insert(cnonce1));
            let rpc: Value = serde_json::from_slice(&req.body).unwrap();
            assert_eq!(rpc["method"], "get_version");
            let id = rpc["id"].clone();
            let body = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "version": 196618 }
            }))
            .unwrap();
            write_http_response(
                &mut s,
                "200 OK",
                &[("Content-Type", "application/json")],
                &body,
            )
            .await;

            // Request 2a: cached nonce1, nc=00000002 -> 401 stale=true with fresh nonce2
            let (mut s, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut s).await.unwrap();
            let auth = req.headers.get("authorization").unwrap();
            let cnonce2 =
                verify_digest_header(auth, user, &pass_srv, realm, "nonce1", "00000002").unwrap();
            assert!(seen_cnonces.insert(cnonce2));
            write_http_response(
                &mut s,
                "401 Unauthorized",
                &[(
                    "WWW-Authenticate",
                    r#"Digest realm="monero-rpc", nonce="nonce2", qop="auth", algorithm=MD5, stale=true"#,
                )],
                b"",
            )
            .await;

            // Request 2b: rotated nonce2, nc=00000001, fresh cnonce -> 200 OK
            let (mut s, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut s).await.unwrap();
            let auth = req.headers.get("authorization").unwrap();
            let cnonce3 =
                verify_digest_header(auth, user, &pass_srv, realm, "nonce2", "00000001").unwrap();
            assert!(seen_cnonces.insert(cnonce3));
            let rpc: Value = serde_json::from_slice(&req.body).unwrap();
            let id = rpc["id"].clone();
            let body = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "version": 196619 }
            }))
            .unwrap();
            write_http_response(
                &mut s,
                "200 OK",
                &[("Content-Type", "application/json")],
                &body,
            )
            .await;
        });

        let url = Url::parse(&format!("http://{addr}/json_rpc")).unwrap();
        let client =
            RpcClient::new(url, user.to_string(), pass.clone(), Duration::from_secs(2)).unwrap();

        let v1: Value = client.call("get_version", json!({})).await.unwrap();
        assert_eq!(v1["version"], 196618);
        let v2: Value = client.call("get_version", json!({})).await.unwrap();
        assert_eq!(v2["version"], 196619);

        server.await.unwrap();
    }

    // 2. Wrong password -> 401 twice -> Auth error, no endless retry, secret redacted
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_srv = Arc::clone(&attempts);

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap();
                let _req = read_http_request(&mut s).await.unwrap();
                attempts_srv.fetch_add(1, Ordering::SeqCst);
                write_http_response(
                    &mut s,
                    "401 Unauthorized",
                    &[(
                        "WWW-Authenticate",
                        r#"Digest realm="monero-rpc", nonce="badpw", qop="auth", algorithm=MD5"#,
                    )],
                    b"",
                )
                .await;
            }
        });

        let wrong_pass = Zeroizing::new("wrong-password-do-not-leak".to_string());
        let url = Url::parse(&format!("http://{addr}/json_rpc")).unwrap();
        let client = RpcClient::new(
            url,
            user.to_string(),
            wrong_pass.clone(),
            Duration::from_secs(2),
        )
        .unwrap();

        let err = client
            .call::<_, Value>("get_version", json!({}))
            .await
            .unwrap_err();
        assert!(
            matches!(err, WalletError::Auth(_)),
            "expected Auth error, got {err:?}"
        );
        assert!(!err.to_string().contains(wrong_pass.as_str()));
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        server.await.unwrap();
    }

    // 3. Wrong response ID -> InvalidResponse, zero retries
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pass_srv = pass.clone();
        let authed_calls = Arc::new(AtomicUsize::new(0));
        let authed_srv = Arc::clone(&authed_calls);

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut s).await.unwrap();
            write_http_response(
                &mut s,
                "401 Unauthorized",
                &[(
                    "WWW-Authenticate",
                    r#"Digest realm="monero-rpc", nonce="n-id", qop="auth", algorithm=MD5"#,
                )],
                b"",
            )
            .await;

            let (mut s, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut s).await.unwrap();
            verify_digest_header(
                req.headers.get("authorization").unwrap(),
                user,
                &pass_srv,
                realm,
                "n-id",
                "00000001",
            )
            .unwrap();
            authed_srv.fetch_add(1, Ordering::SeqCst);
            let body = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": "wrong-id-999",
                "result": { "version": 1 }
            }))
            .unwrap();
            write_http_response(
                &mut s,
                "200 OK",
                &[("Content-Type", "application/json")],
                &body,
            )
            .await;
        });

        let url = Url::parse(&format!("http://{addr}/json_rpc")).unwrap();
        let client =
            RpcClient::new(url, user.to_string(), pass.clone(), Duration::from_secs(2)).unwrap();
        let err = client
            .call::<_, Value>("sign_multisig", json!({"tx_data_hex": "aa"}))
            .await
            .unwrap_err();
        assert!(
            matches!(err, WalletError::InvalidResponse(_)),
            "expected InvalidResponse, got {err:?}"
        );
        assert_eq!(authed_calls.load(Ordering::SeqCst), 1);
        server.await.unwrap();
    }

    // 4. Timeout -> Transport error, zero retries
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let authed_calls = Arc::new(AtomicUsize::new(0));
        let authed_srv = Arc::clone(&authed_calls);

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut s).await.unwrap();
            write_http_response(
                &mut s,
                "401 Unauthorized",
                &[(
                    "WWW-Authenticate",
                    r#"Digest realm="monero-rpc", nonce="n-to", qop="auth", algorithm=MD5"#,
                )],
                b"",
            )
            .await;

            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut s).await.unwrap();
            authed_srv.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(500)).await;
        });

        let url = Url::parse(&format!("http://{addr}/json_rpc")).unwrap();
        let client = RpcClient::new(
            url,
            user.to_string(),
            pass.clone(),
            Duration::from_millis(120),
        )
        .unwrap();
        let err = client
            .call::<_, Value>("transfer", json!({}))
            .await
            .unwrap_err();
        assert!(
            matches!(err, WalletError::Transport(_)),
            "expected Transport timeout, got {err:?}"
        );
        assert_eq!(authed_calls.load(Ordering::SeqCst), 1);
        server.await.unwrap();
    }

    // 5. Malformed JSON + bounded response + redirect refusal
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Unauthenticated -> 401
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut s).await.unwrap();
            write_http_response(
                &mut s,
                "401 Unauthorized",
                &[(
                    "WWW-Authenticate",
                    r#"Digest realm="monero-rpc", nonce="n-mal", qop="auth", algorithm=MD5"#,
                )],
                b"",
            )
            .await;

            // Malformed JSON
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut s).await.unwrap();
            write_http_response(
                &mut s,
                "200 OK",
                &[("Content-Type", "application/json")],
                b"{not-valid-json",
            )
            .await;

            // Oversized response (> max_response_bytes)
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut s).await.unwrap();
            let huge = vec![b'a'; 4096];
            write_http_response(
                &mut s,
                "200 OK",
                &[("Content-Type", "application/json")],
                &huge,
            )
            .await;

            // Redirect 302 must not be followed
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut s).await.unwrap();
            write_http_response(
                &mut s,
                "302 Found",
                &[("Location", "http://127.0.0.1:1/evil")],
                b"",
            )
            .await;
        });

        let url = Url::parse(&format!("http://{addr}/json_rpc")).unwrap();
        let client = RpcClient::new(url, user.to_string(), pass.clone(), Duration::from_secs(2))
            .unwrap()
            .with_max_response_bytes(1024);

        let err_mal = client
            .call::<_, Value>("get_version", json!({}))
            .await
            .unwrap_err();
        assert!(matches!(err_mal, WalletError::InvalidResponse(_)));

        let err_huge = client
            .call::<_, Value>("get_version", json!({}))
            .await
            .unwrap_err();
        assert!(matches!(err_huge, WalletError::InvalidResponse(_)));

        let err_redir = client
            .call::<_, Value>("get_version", json!({}))
            .await
            .unwrap_err();
        assert!(matches!(
            err_redir,
            WalletError::InvalidResponse(_) | WalletError::Transport(_)
        ));

        server.await.unwrap();
    }

    // 6. Distinguish Digest 401 renegotiation from repeating an accepted mutating operation
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pass_srv = pass.clone();
        let accepted_mutations = Arc::new(AtomicUsize::new(0));
        let accepted_srv = Arc::clone(&accepted_mutations);

        let server = tokio::spawn(async move {
            // Initial read-only call -> 401 -> 200 (caches nonce1)
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut s).await.unwrap();
            write_http_response(
                &mut s,
                "401 Unauthorized",
                &[(
                    "WWW-Authenticate",
                    r#"Digest realm="monero-rpc", nonce="m1", qop="auth", algorithm=MD5"#,
                )],
                b"",
            )
            .await;

            let (mut s, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut s).await.unwrap();
            verify_digest_header(
                req.headers.get("authorization").unwrap(),
                user,
                &pass_srv,
                realm,
                "m1",
                "00000001",
            )
            .unwrap();
            let rpc: Value = serde_json::from_slice(&req.body).unwrap();
            let body = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": rpc["id"],
                "result": { "version": 1 }
            }))
            .unwrap();
            write_http_response(
                &mut s,
                "200 OK",
                &[("Content-Type", "application/json")],
                &body,
            )
            .await;

            // Mutating call with cached m1 -> 401 stale=true with m2 (NOT executed yet!)
            let (mut s, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut s).await.unwrap();
            verify_digest_header(
                req.headers.get("authorization").unwrap(),
                user,
                &pass_srv,
                realm,
                "m1",
                "00000002",
            )
            .unwrap();
            write_http_response(
                &mut s,
                "401 Unauthorized",
                &[(
                    "WWW-Authenticate",
                    r#"Digest realm="monero-rpc", nonce="m2", qop="auth", algorithm=MD5, stale=true"#,
                )],
                b"",
            )
            .await;

            // Retried mutating call with fresh m2 -> server accepts operation, then drops connection
            let (mut s, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut s).await.unwrap();
            verify_digest_header(
                req.headers.get("authorization").unwrap(),
                user,
                &pass_srv,
                realm,
                "m2",
                "00000001",
            )
            .unwrap();
            accepted_srv.fetch_add(1, Ordering::SeqCst);
            drop(s);
        });

        let url = Url::parse(&format!("http://{addr}/json_rpc")).unwrap();
        let client =
            RpcClient::new(url, user.to_string(), pass.clone(), Duration::from_secs(2)).unwrap();
        let _: Value = client.call("get_version", json!({})).await.unwrap();
        let err = client
            .call::<_, Value>("sign_multisig", json!({"tx_data_hex": "bb"}))
            .await
            .unwrap_err();
        assert!(matches!(err, WalletError::Transport(_)));
        assert_eq!(accepted_mutations.load(Ordering::SeqCst), 1);
        server.await.unwrap();
    }
}

fn write_fake_wrapper(dir: &Path, state_dir: &Path, mode: &str) -> PathBuf {
    fs::create_dir_all(state_dir).unwrap();
    let test_exe = std::env::current_exe().unwrap();
    let script = dir.join("fake-monero-wallet-rpc.sh");
    let content = format!(
        "#!/bin/sh\n\
         ARGS_FILE=\"{state}/args-$$.txt\"\n\
         : > \"$ARGS_FILE\"\n\
         for a in \"$@\"; do\n\
           printf '%s\\n' \"$a\" >> \"$ARGS_FILE\"\n\
         done\n\
         export CONCLAVE_FAKE_ARGS_FILE=\"$ARGS_FILE\"\n\
         export CONCLAVE_FAKE_STATE_DIR=\"{state}\"\n\
         export CONCLAVE_FAKE_MODE=\"{mode}\"\n\
         exec \"{exe}\" --exact fake_child_entrypoint --ignored >/dev/null 2>&1\n",
        state = state_dir.display(),
        mode = mode,
        exe = test_exe.display(),
    );
    fs::write(&script, content).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    script
}

fn base_config(binary_path: PathBuf, wallet_dir: PathBuf) -> WalletConfig {
    WalletConfig {
        binary_path,
        wallet_dir,
        network: Network::Mainnet,
        daemon_url: Url::parse("http://127.0.0.1:18081").unwrap(),
        trusted_daemon: true,
        timeout: Duration::from_secs(3),
    }
}

fn list_conf_files(dir: &Path) -> Vec<PathBuf> {
    if !dir.exists() {
        return Vec::new();
    }
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("conf"))
        .collect()
}

#[tokio::test]
async fn lifecycle_child() {
    let wallet_pw = Zeroizing::new("vault-wallet-secret-pw".to_string());

    // 1. Reject unprotected remote daemon configurations before spawning anything
    {
        let tmp = TempDir::new().unwrap();
        let missing_bin = tmp.path().join("never-spawned");
        let wallet_dir = tmp.path().join("wallet");
        for bad_url in [
            "http://192.168.1.50:18081",
            "http://node.example.com:18081",
            "http://abcdef.onion:18081",
            "http://0.0.0.0:18081",
            "ftp://127.0.0.1:18081",
            "http://user:pass@127.0.0.1:18081",
        ] {
            let mut cfg = base_config(missing_bin.clone(), wallet_dir.clone());
            cfg.daemon_url = Url::parse(bad_url).unwrap();
            let err = RpcWallet::start(cfg, wallet_pw.clone()).await.unwrap_err();
            assert!(
                matches!(err, WalletError::InvalidState(_)),
                "expected InvalidState for {bad_url}, got {err:?}"
            );
            assert!(list_conf_files(&wallet_dir).is_empty());
        }
    }

    // 2. Missing binary -> ProcessUnavailable, zero leftover conf files
    {
        let tmp = TempDir::new().unwrap();
        let wallet_dir = tmp.path().join("wallet");
        let cfg = base_config(tmp.path().join("does-not-exist"), wallet_dir.clone());
        let err = RpcWallet::start(cfg, wallet_pw.clone()).await.unwrap_err();
        assert!(matches!(err, WalletError::ProcessUnavailable(_)));
        assert!(list_conf_files(&wallet_dir).is_empty());
    }

    // 3. Early exit -> fails quickly with ProcessUnavailable, cleans up conf files
    {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let wallet_dir = tmp.path().join("wallet");
        let bin = write_fake_wrapper(tmp.path(), &state_dir, "early_exit");
        let mut cfg = base_config(bin, wallet_dir.clone());
        cfg.timeout = Duration::from_secs(10);
        let started = std::time::Instant::now();
        let err = RpcWallet::start(cfg, wallet_pw.clone()).await.unwrap_err();
        assert!(matches!(err, WalletError::ProcessUnavailable(_)));
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(list_conf_files(&wallet_dir).is_empty());
    }

    // 4. Competing port collision on first attempt -> retries on unique port with fresh secret
    {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let wallet_dir = tmp.path().join("wallet");
        let bin = write_fake_wrapper(tmp.path(), &state_dir, "competing_port_once");
        let cfg = base_config(bin, wallet_dir.clone());
        let mut wallet = RpcWallet::start(cfg, wallet_pw.clone()).await.unwrap();

        let attempts_raw = fs::read_to_string(state_dir.join("attempts.log")).unwrap();
        let lines: Vec<&str> = attempts_raw.lines().collect();
        assert_eq!(lines.len(), 2, "expected 1 collision retry + 1 success");
        let parts0: Vec<&str> = lines[0].split('|').collect();
        let parts1: Vec<&str> = lines[1].split('|').collect();
        assert_ne!(parts0[0], parts1[0], "retry must bind a new unique port");
        assert_ne!(
            parts0[1], parts1[1],
            "retry must generate a fresh random RPC login secret"
        );

        wallet.shutdown().await.unwrap();
        assert!(list_conf_files(&wallet_dir).is_empty());
    }

    // 5. Permissions (0700 dir, 0600 conf), no argv secrets, no experimental CLI flag, redacted Debug, cleanup
    {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let wallet_dir = tmp.path().join("wallet");
        fs::create_dir_all(&wallet_dir).unwrap();
        // Intentionally overly permissive pre-existing directory permissions
        fs::set_permissions(&wallet_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let bin = write_fake_wrapper(tmp.path(), &state_dir, "healthy");
        let cfg = base_config(bin, wallet_dir.clone());
        let mut wallet = RpcWallet::start(cfg, wallet_pw.clone()).await.unwrap();

        let dir_mode = fs::metadata(&wallet_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "wallet_dir must be tightened to 0700");

        let meta_txt = fs::read_to_string(state_dir.join("meta.txt")).unwrap();
        let mut kv = std::collections::BTreeMap::new();
        for line in meta_txt.lines() {
            if let Some((k, v)) = line.split_once('=') {
                kv.insert(k.to_string(), v.to_string());
            }
        }
        assert_eq!(kv.get("conf_mode").map(String::as_str), Some("0600"));
        let rpc_secret = kv.get("rpc_secret").unwrap();
        assert_eq!(rpc_secret.len(), 64);
        assert!(rpc_secret.bytes().all(|b| b.is_ascii_hexdigit()));

        let args_txt = fs::read_to_string(state_dir.join("argv.txt")).unwrap();
        assert!(!args_txt.contains("--rpc-login"));
        assert!(!args_txt.contains("--password"));
        assert!(!args_txt.contains("--enable-multisig-experimental"));
        assert!(!args_txt.contains(rpc_secret));
        assert!(!args_txt.contains(wallet_pw.as_str()));

        let dbg = format!("{wallet:?}");
        assert!(!dbg.contains(rpc_secret));
        assert!(!dbg.contains(wallet_pw.as_str()));

        let conf_files = list_conf_files(&wallet_dir);
        assert_eq!(conf_files.len(), 1);

        // Zero repeated mutating calls after an ambiguous response using RpcClient
        let endpoint = wallet.endpoint_url().clone();
        let client = RpcClient::new(
            endpoint,
            "conclave".to_string(),
            Zeroizing::new(rpc_secret.clone()),
            Duration::from_millis(200),
        )
        .unwrap();
        let err = client
            .call::<_, Value>("ambiguous_mutation", json!({"tx_data_hex": "deadbeef"}))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            WalletError::InvalidResponse(_) | WalletError::Transport(_)
        ));
        let mut_count: usize = fs::read_to_string(state_dir.join("mutation_count.txt"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(mut_count, 1, "mutating call must never be repeated");

        wallet.shutdown().await.unwrap();
        // Idempotent second shutdown
        wallet.shutdown().await.unwrap();
        assert!(list_conf_files(&wallet_dir).is_empty());
    }

    // 6. Hung child ignoring SIGTERM -> shutdown timeout + SIGKILL + wait + cleanup
    {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let wallet_dir = tmp.path().join("wallet");
        let bin = write_fake_wrapper(tmp.path(), &state_dir, "ignore_sigterm");
        let mut cfg = base_config(bin, wallet_dir.clone());
        cfg.timeout = Duration::from_millis(350);

        let mut wallet = RpcWallet::start(cfg, wallet_pw.clone()).await.unwrap();
        let pid: u32 = fs::read_to_string(state_dir.join("pid.txt"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();

        wallet.shutdown().await.unwrap();
        assert!(list_conf_files(&wallet_dir).is_empty());

        let alive = std::process::Command::new("/bin/kill")
            .arg("-0")
            .arg(pid.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(!alive, "hung child pid {pid} must be reaped after SIGKILL");
    }

    // 7. Drop without explicit shutdown still kills child and cleans up ephemeral config
    {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let wallet_dir = tmp.path().join("wallet");
        let bin = write_fake_wrapper(tmp.path(), &state_dir, "healthy");
        let cfg = base_config(bin, wallet_dir.clone());
        let wallet = RpcWallet::start(cfg, wallet_pw.clone()).await.unwrap();
        let pid: u32 = fs::read_to_string(state_dir.join("pid.txt"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(list_conf_files(&wallet_dir).len(), 1);
        drop(wallet);
        assert!(list_conf_files(&wallet_dir).is_empty());
        tokio::time::sleep(Duration::from_millis(50)).await;
        let alive = std::process::Command::new("/bin/kill")
            .arg("-0")
            .arg(pid.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(!alive, "dropped child pid {pid} must be killed");
    }
}

#[tokio::test]
#[ignore]
async fn lifecycle_pinned_monero_binary() {
    let candidates = [
        std::env::var("MONERO_WALLET_RPC_BIN")
            .ok()
            .map(PathBuf::from),
        Some(PathBuf::from("/usr/local/bin/monero-wallet-rpc")),
        Some(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../.conclave-dev/monero/v0.18.5.5/monero-wallet-rpc"),
        ),
        Some(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../../../.conclave-dev/monero/v0.18.5.5/monero-wallet-rpc"),
        ),
    ];
    let bin = candidates
        .into_iter()
        .flatten()
        .find(|p| p.is_file())
        .expect("pinned monero-wallet-rpc binary not found");

    let tmp = TempDir::new().unwrap();
    let wallet_dir = tmp.path().join("wallet");
    let cfg = WalletConfig {
        binary_path: bin,
        wallet_dir: wallet_dir.clone(),
        network: Network::Mainnet,
        daemon_url: Url::parse("http://127.0.0.1:18081").unwrap(),
        trusted_daemon: true,
        timeout: Duration::from_secs(10),
    };
    let password = Zeroizing::new("pinned-test-password".to_string());
    let mut wallet = RpcWallet::start(cfg, password).await.unwrap();
    let dir_mode = fs::metadata(&wallet_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    assert_eq!(list_conf_files(&wallet_dir).len(), 1);
    wallet.shutdown().await.unwrap();
    assert!(list_conf_files(&wallet_dir).is_empty());
}

#[test]
#[ignore]
fn fake_child_entrypoint() {
    let Ok(args_file) = std::env::var("CONCLAVE_FAKE_ARGS_FILE") else {
        return;
    };
    let state_dir = PathBuf::from(std::env::var("CONCLAVE_FAKE_STATE_DIR").unwrap());
    let mode = std::env::var("CONCLAVE_FAKE_MODE").unwrap();
    let args: Vec<String> = fs::read_to_string(args_file)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();

    if mode == "early_exit" {
        std::process::exit(1);
    }

    let find_flag = |name: &str| -> String {
        let idx = args.iter().position(|a| a == name).unwrap();
        args[idx + 1].clone()
    };

    let port: u16 = find_flag("--rpc-bind-port").parse().unwrap();
    let wallet_dir = PathBuf::from(find_flag("--wallet-dir"));
    let conf_path = PathBuf::from(find_flag("--config-file"));
    let conf_mode = fs::metadata(&conf_path).unwrap().permissions().mode() & 0o777;
    let conf_body = fs::read_to_string(&conf_path).unwrap();
    let login = conf_body
        .lines()
        .find_map(|l| l.strip_prefix("rpc-login="))
        .unwrap()
        .to_string();
    let (user, rpc_secret) = login.split_once(':').unwrap();

    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(state_dir.join("attempts.log"))
        .unwrap();
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(state_dir.join("attempts.log"))
            .unwrap();
        writeln!(f, "{port}|{rpc_secret}").unwrap();
    }

    let attempt_count = fs::read_to_string(state_dir.join("attempts.log"))
        .unwrap()
        .lines()
        .count();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async move {
        if mode == "competing_port_once" && attempt_count == 1 {
            // Simulate another listener holding this port with different credentials before child exits.
            if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await {
                if let Ok(Ok((mut s, _))) =
                    tokio::time::timeout(Duration::from_millis(120), listener.accept()).await
                {
                    let _ = read_http_request(&mut s).await;
                    write_http_response(
                        &mut s,
                        "401 Unauthorized",
                        &[(
                            "WWW-Authenticate",
                            r#"Digest realm="monero-rpc", nonce="other", qop="auth", algorithm=MD5"#,
                        )],
                        b"",
                    )
                    .await;
                }
            }
            std::process::exit(1);
        }

        let dir_mode = fs::metadata(&wallet_dir).unwrap().permissions().mode() & 0o777;
        fs::write(
            state_dir.join("meta.txt"),
            format!(
                "dir_mode={dir_mode:04o}\nconf_mode={conf_mode:04o}\nrpc_secret={rpc_secret}\n"
            ),
        )
        .unwrap();
        fs::write(state_dir.join("argv.txt"), args.join("\n")).unwrap();
        fs::write(state_dir.join("pid.txt"), std::process::id().to_string()).unwrap();

        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();

        let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let mut mutation_count = 0usize;
        let mut nonce_seq = 0usize;
        let mut nonces: std::collections::HashMap<String, u32> = std::collections::HashMap::new();

        loop {
            tokio::select! {
                _ = sigterm.recv() => {
                    if mode != "ignore_sigterm" {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((mut s, _)) = accepted else { break; };
                    let Some(req) = read_http_request(&mut s).await else { continue; };
                    let auth_ok = req.headers.get("authorization").and_then(|auth| {
                        let params = parse_digest_auth(auth)?;
                        let req_nonce = params.get("nonce")?.clone();
                        let last_nc = nonces.get_mut(&req_nonce)?;
                        let next_nc = *last_nc + 1;
                        let expected_nc = format!("{next_nc:08x}");
                        verify_digest_header(auth, user, rpc_secret, "monero-rpc", &req_nonce, &expected_nc)?;
                        *last_nc = next_nc;
                        Some(())
                    });
                    if auth_ok.is_none() {
                        nonce_seq += 1;
                        let fresh_nonce = format!("fake-child-nonce-{nonce_seq}");
                        nonces.insert(fresh_nonce.clone(), 0);
                        let challenge = format!(
                            "Digest realm=\"monero-rpc\", nonce=\"{fresh_nonce}\", qop=\"auth\", algorithm=MD5"
                        );
                        write_http_response(
                            &mut s,
                            "401 Unauthorized",
                            &[("WWW-Authenticate", challenge.as_str())],
                            b"",
                        )
                        .await;
                        continue;
                    }
                    let rpc: Value = serde_json::from_slice(&req.body).unwrap();
                    let method = rpc["method"].as_str().unwrap_or("");
                    let id = rpc["id"].clone();
                    match method {
                        "get_version" => {
                            let body = serde_json::to_vec(&json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": { "version": 196618 }
                            }))
                            .unwrap();
                            write_http_response(&mut s, "200 OK", &[("Content-Type", "application/json")], &body).await;
                        }
                        "ambiguous_mutation" => {
                            mutation_count += 1;
                            fs::write(state_dir.join("mutation_count.txt"), mutation_count.to_string()).unwrap();
                            // Send malformed JSON after accepting the mutating call.
                            write_http_response(&mut s, "200 OK", &[("Content-Type", "application/json")], b"{truncated").await;
                        }
                        "stop_wallet" => {
                            if mode == "ignore_sigterm" {
                                let body = serde_json::to_vec(&json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "error": { "code": -13, "message": "No wallet file" }
                                }))
                                .unwrap();
                                write_http_response(&mut s, "200 OK", &[("Content-Type", "application/json")], &body).await;
                            } else {
                                let body = serde_json::to_vec(&json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {}
                                }))
                                .unwrap();
                                write_http_response(&mut s, "200 OK", &[("Content-Type", "application/json")], &body).await;
                                break;
                            }
                        }
                        _ => {
                            let body = serde_json::to_vec(&json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32601, "message": "Method not found" }
                            }))
                            .unwrap();
                            write_http_response(&mut s, "200 OK", &[("Content-Type", "application/json")], &body).await;
                        }
                    }
                }
            }
        }
    });
}
