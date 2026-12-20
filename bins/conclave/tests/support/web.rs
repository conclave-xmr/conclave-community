use conclave::web;
use serde_json::{Value, json};
use std::{fs, net::SocketAddr, path::Path};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
pub(super) struct Client {
    addr: SocketAddr,
    headers: String,
}
impl Client {
    pub(super) async fn connect(root: &Path) -> Self {
        Self::connect_with(root, web::api(root)).await
    }
    pub(super) async fn connect_with(root: &Path, api: axum::Router) -> Self {
        let (listener, app) = web::bind(root, 0, api).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut c = Self {
            addr,
            headers: String::new(),
        };
        c.call("/api/vaults", None, 401).await;
        let token = fs::read_to_string(root.join("ui_session.token")).unwrap();
        let (headers, body) = c
            .call("/api/session/bootstrap", Some(json!({"token":token})), 200)
            .await;
        let cookie = headers
            .split("set-cookie: ")
            .nth(1)
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        c.headers = format!(
            "Cookie: {cookie}\r\nX-Conclave-CSRF: {}\r\n",
            body["csrf"].as_str().unwrap()
        );
        c
    }
    pub(super) async fn call(&self, path: &str, data: Option<Value>, code: u16) -> (String, Value) {
        let mut stream = tokio::net::TcpStream::connect(self.addr).await.unwrap();
        let method = if data.is_some() { "POST" } else { "GET" };
        let body = data.map(|d| d.to_string()).unwrap_or_default();
        let addr = self.addr;
        stream.write_all(format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{}Content-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",self.headers,body.len()).as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        let (headers, body) = raw.split_once("\r\n\r\n").unwrap();
        assert!(
            headers.starts_with(&format!("HTTP/1.1 {code} ")),
            "{headers}"
        );
        (
            headers.into(),
            if body.is_empty() {
                Value::Null
            } else {
                serde_json::from_str(body).unwrap()
            },
        )
    }
}
