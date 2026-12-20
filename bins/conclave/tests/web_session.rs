#[cfg(not(feature = "web"))]
#[test]
fn explains_feature() {
    for exe in [env!("CARGO_BIN_EXE_cv"), env!("CARGO_BIN_EXE_conclave")] {
        let out = std::process::Command::new(exe).arg("ui").output().unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("--features web"));
    }
}

#[cfg(feature = "web")]
mod ui {
    use axum::{Router, routing::post};
    use clap::Parser;
    use conclave::{Cli, Commands, web};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn send(port: u16, path: &str, headers: &str, body: Option<&str>) -> String {
        let mut socket = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let method = if body.is_some() { "POST" } else { "GET" };
        let body = body.unwrap_or_default();
        socket.write_all(format!("{method} {path} HTTP/1.1\r\n{headers}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
        let mut reply = String::new();
        socket.read_to_string(&mut reply).await.unwrap();
        for header in [
            "cache-control: no-store",
            "x-content-type-options: nosniff",
            "referrer-policy: no-referrer",
            "content-security-policy: default-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data: blob:; font-src 'self'; frame-ancestors 'none'",
        ] {
            assert!(reply.lines().any(|l| l == header), "{header}");
        }
        reply
    }

    fn status(reply: &str) -> &str {
        reply.split_whitespace().nth(1).unwrap()
    }

    #[test]
    fn restrictive_umask() {
        // Keep the process-wide umask change isolated from concurrent tests.
        let result = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                r#"umask 0777 && exec "$1" --exact ui::authority_and_session"#,
                "test",
            ])
            .arg(std::env::current_exe().unwrap())
            .status()
            .unwrap();
        assert!(result.success());
    }

    #[tokio::test]
    async fn cleanup_preserves_an_unrestorable_replacement() {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.path().join("ui_session.token");
        let launch = web::bind(root.path(), 0, Router::new()).await.unwrap();
        std::fs::rename(&path, root.path().join("old")).unwrap();
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("marker"), "preserve").unwrap();
        drop(launch);
        let staging = std::fs::read_dir(root.path())
            .unwrap()
            .flatten()
            .find(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".ui-token-")
            })
            .unwrap();
        assert_eq!(
            staging.metadata().unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::read_to_string(staging.path().join("candidate/marker")).unwrap(),
            "preserve"
        );
    }

    #[tokio::test]
    async fn pending_token_is_bound_to_its_file() {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.path().join("ui_session.token");
        let (listener, app) = web::bind(root.path(), 0, Router::new()).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop((listener, app));
        assert!(!path.exists());

        let (listener, app) = web::bind(root.path(), port, Router::new()).await.unwrap();
        let addr = listener.local_addr().unwrap();
        assert_eq!(addr.port(), port);
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let token = std::fs::read_to_string(&path).unwrap();
        std::fs::rename(&path, root.path().join("old")).unwrap();
        std::fs::write(&path, "replacement").unwrap();
        let origin = format!("Host: {addr}\r\nOrigin: http://{addr}");
        let body = format!(r#"{{"token":"{token}"}}"#);
        let reply = send(port, "/api/session/bootstrap", &origin, Some(&body)).await;
        assert_eq!(status(&reply), "500");
        assert!(!reply.contains("set-cookie"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "replacement");
        // Even if the original is restored, a failed claim invalidates the session.
        std::fs::rename(root.path().join("old"), &path).unwrap();
        let retry = send(port, "/api/session/bootstrap", &origin, Some(&body)).await;
        assert_eq!(status(&retry), "401");
        assert!(path.exists());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn authority_and_session() {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let api = Router::new().route("/api/test", post(|| async { "ok" }));
        let (listener, app) = web::bind(root.path(), 0, api).await.unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(addr.ip() == std::net::Ipv4Addr::LOCALHOST);
        let port = addr.port();
        assert!(matches!(
            Cli::try_parse_from(["cv", "ui", "--port", "8333", "--open"])
                .unwrap()
                .command,
            Commands::Ui {
                port: Some(8333),
                open: true
            }
        ));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let path = root.path().join("ui_session.token");
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let token = std::fs::read_to_string(&path).unwrap();
        assert_eq!(token.len(), 64);
        assert!(web::bind(root.path(), 0, Router::new()).await.is_err());
        let host = format!("Host: {addr}");
        let origin = format!("{host}\r\nOrigin: http://{addr}");
        let shell = send(port, "/", &host, None).await;
        let script = shell
            .split("src=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        assert!(script.starts_with("/assets/"));
        assert_eq!(status(&send(port, script, &host, None).await), "200");
        for bad in [
            format!("{host}\r\n{host}"),
            format!("Host: localhost.evil:{port}"),
            format!("Host: [::1]:{port}"),
            "Host: localhost:1".to_owned(),
            format!("{host}\r\nOrigin: http://localhost:{port}"),
            format!("{origin}\r\nOrigin: http://{addr}"),
            format!("{host}\r\nOrigin: null"),
        ] {
            assert_eq!(status(&send(port, script, &bad, None).await), "403");
        }
        assert_eq!(
            status(&send(port, "/", &format!("Host: localhost:{port}"), None).await),
            "200"
        );
        let boot = "/api/session/bootstrap";
        let body = format!(r#"{{"token":"{token}"}}"#);
        assert_eq!(status(&send(port, boot, &host, Some(&body)).await), "403");
        assert_eq!(status(&send(port, boot, &origin, Some("{}")).await), "400");
        assert_eq!(
            status(&send(port, boot, &origin, Some(&"x".repeat(8192))).await),
            "413"
        );
        assert_eq!(
            status(&send(port, boot, &origin, Some(r#"{"token":"invalid"}"#)).await),
            "401"
        );
        let array = format!(r#"["{token}"]"#);
        assert_eq!(
            status(&send(port, boot, &origin, Some(&array)).await),
            "400"
        );
        let (a, b) = tokio::join!(
            send(port, boot, &origin, Some(&body)),
            send(port, boot, &origin, Some(&body))
        );
        let (ok, failed) = if status(&a) == "200" { (a, b) } else { (b, a) };
        assert_eq!(status(&ok), "200");
        assert_eq!(status(&failed), "401");
        assert!(!path.exists());
        let set = ok
            .lines()
            .find_map(|l| l.strip_prefix("set-cookie: "))
            .unwrap();
        assert!(set.starts_with(&format!("conclave_session_{port}=")));
        assert!(set.ends_with("; HttpOnly; SameSite=Strict; Path=/"));
        let cookie = set.split(';').next().unwrap();
        let reply: serde_json::Value =
            serde_json::from_str(ok.split_once("\r\n\r\n").unwrap().1).unwrap();
        let csrf = reply["csrf"].as_str().unwrap();
        assert_eq!(csrf.len(), 64);
        assert_ne!(csrf, token);
        assert!(!cookie.contains(csrf) && !cookie.contains(&token));
        let auth = format!("{origin}\r\nCookie: {cookie}");
        assert!(send(port, "/api/session", &auth, None).await.contains(csrf));
        let valid = format!("{auth}\r\nX-Conclave-CSRF: {csrf}");
        for route in ["/api/test", "/api/session/logout"] {
            assert_eq!(status(&send(port, route, &origin, Some("")).await), "401");
            assert_eq!(status(&send(port, route, &auth, Some("")).await), "403");
            assert_eq!(
                status(
                    &send(
                        port,
                        route,
                        &format!("{auth}\r\nX-Conclave-CSRF: wrong"),
                        Some("")
                    )
                    .await
                ),
                "403"
            );
            assert!(status(&send(port, route, &valid, Some("")).await).starts_with('2'));
        }
        assert_eq!(
            status(&send(port, "/api/session", &auth, None).await),
            "401"
        );
        symlink(root.path().join("target"), &path).unwrap();
        assert!(web::bind(root.path(), 0, Router::new()).await.is_err());
        assert!(path.is_symlink());
    }
}
