use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use sha2::{Digest, Sha224};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

fn trojan_hash(password: &str) -> String {
    let digest = Sha224::digest(password.as_bytes());
    let mut out = String::with_capacity(56);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

async fn pick_free_port() -> std::net::SocketAddr {
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    addr
}

async fn wait_for_port(addr: std::net::SocketAddr) {
    for _ in 0..60 {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {addr}");
}

#[tokio::test]
async fn e2e_server_and_client_opencode_paths() {
    // 1. Start a local TCP echo server
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = echo_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // 2. Start a simple plain HTTP server (to test plain HTTP proxy rewriting)
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_target_addr = http_listener.local_addr().unwrap();
    let http_target_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = http_listener.accept().await {
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(
                req.starts_with("GET /search?q=opencode HTTP/1.1\r\n"),
                "unexpected rewritten request: {req:?}"
            );
            assert!(
                !req.to_ascii_lowercase().contains("proxy-connection:"),
                "Proxy-Connection header should be stripped"
            );
            let body = "search-ok";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    // 3. Start trojan-ws server
    let srv_addr = pick_free_port().await;
    let bin = env!("CARGO_BIN_EXE_trojan-ws");
    let password = "integration-test-password";
    let ws_path = "/secret-e2e";

    let mut srv = Command::new(bin)
        .args([
            "server",
            "--tunnel",
            "none",
            "--egress",
            "direct",
            "--listen",
            &srv_addr.to_string(),
            "--password",
            password,
            "--ws-path",
            ws_path,
            "--allow-private",
            "--stats-interval-secs",
            "0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn trojan-ws server");
    wait_for_port(srv_addr).await;

    // 4. Direct protocol guards: wrong path & bad password
    assert!(connect_async(&format!("ws://{srv_addr}/wrong-path"))
        .await
        .is_err());

    let ws_url = format!("ws://{srv_addr}{ws_path}");
    let (mut bad_ws, _) = connect_async(&ws_url).await.unwrap();
    let mut bad_frame = Vec::new();
    bad_frame.extend_from_slice(trojan_hash("wrong-pw").as_bytes());
    bad_frame.extend_from_slice(b"\r\n\x01\x01");
    bad_frame.extend_from_slice(&[127, 0, 0, 1]);
    bad_frame.extend_from_slice(&echo_addr.port().to_be_bytes());
    bad_frame.extend_from_slice(b"\r\nshould-not-arrive");
    bad_ws
        .send(Message::Binary(Bytes::from(bad_frame)))
        .await
        .unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(2), bad_ws.next())
        .await
        .expect("bad auth should close promptly");
    assert!(matches!(
        resp,
        None | Some(Ok(Message::Close(_))) | Some(Err(_))
    ));

    // 5. Start trojan-ws client pointing at server
    let http_proxy_addr = pick_free_port().await;
    let socks_proxy_addr = pick_free_port().await;
    let uri = format!(
        "trojan://{password}@{srv_addr}?security=none&type=ws&path=%2Fsecret-e2e&host=127.0.0.1#test"
    );

    let mut cli = Command::new(bin)
        .args([
            "client",
            "--uri",
            &uri,
            "--http-listen",
            &http_proxy_addr.to_string(),
            "--socks-listen",
            &socks_proxy_addr.to_string(),
            "--stats-interval-secs",
            "0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn trojan-ws client");
    wait_for_port(http_proxy_addr).await;
    wait_for_port(socks_proxy_addr).await;

    // 6. Test HTTP CONNECT tunnel (opencode HTTPS_PROXY path)
    let mut c = TcpStream::connect(http_proxy_addr).await.unwrap();
    c.write_all(
        format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut hbuf = [0u8; 128];
    let n = c.read(&mut hbuf).await.unwrap();
    let hresp = String::from_utf8_lossy(&hbuf[..n]);
    assert!(
        hresp.starts_with("HTTP/1.1 200"),
        "expected 200 Connection Established, got: {hresp:?}"
    );
    c.write_all(b"opencode-https-connect").await.unwrap();
    let mut ebuf = [0u8; 64];
    let n = c.read(&mut ebuf).await.unwrap();
    assert_eq!(&ebuf[..n], b"opencode-https-connect");
    drop(c);

    // 7. Test plain HTTP absolute-URI proxy (opencode HTTP_PROXY path)
    let mut p = TcpStream::connect(http_proxy_addr).await.unwrap();
    p.write_all(
        format!(
            "GET http://{http_target_addr}/search?q=opencode HTTP/1.1\r\nHost: {http_target_addr}\r\nProxy-Connection: keep-alive\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut presp = Vec::new();
    p.read_to_end(&mut presp).await.unwrap();
    let presp_str = String::from_utf8_lossy(&presp);
    assert!(presp_str.starts_with("HTTP/1.1 200 OK"), "got: {presp_str:?}");
    assert!(presp_str.ends_with("search-ok"), "got: {presp_str:?}");

    // 8. Test SOCKS5h CONNECT (opencode ALL_PROXY path)
    let mut s = TcpStream::connect(socks_proxy_addr).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet).await.unwrap();
    assert_eq!(greet, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0..2], [0x05, 0x00]);
    s.write_all(b"opencode-socks5").await.unwrap();
    let mut sbuf = [0u8; 64];
    let n = s.read(&mut sbuf).await.unwrap();
    assert_eq!(&sbuf[..n], b"opencode-socks5");

    let _ = cli.kill().await;
    let _ = cli.wait().await;
    let _ = srv.kill().await;
    let _ = srv.wait().await;
    http_target_task.abort();
    echo_task.abort();
}
