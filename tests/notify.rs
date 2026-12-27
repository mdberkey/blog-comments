mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::{TestApp, PAGE};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::timeout;

const TEST_USER_ID: &str = "123456789012345678";

#[derive(Debug)]
struct CapturedRequest {
    head: String,
    body: String,
}

impl CapturedRequest {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).expect("webhook body is JSON")
    }

    fn content_type(&self) -> &str {
        self.head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-type")
                    .then(|| value.trim())
            })
            .unwrap_or("")
    }

    fn request_line(&self) -> &str {
        self.head.lines().next().unwrap_or("")
    }
}

enum Behavior {
    Status(&'static str),
    Hang,
}

fn spawn_webhook(behavior: Behavior) -> (String, mpsc::UnboundedReceiver<CapturedRequest>) {
    let (status, hangs) = match behavior {
        Behavior::Status(status) => (Some(status), false),
        Behavior::Hang => (None, true),
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock webhook");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let addr = listener.local_addr().expect("mock webhook address");
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let listener = TcpListener::from_std(listener).expect("tokio listener");
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let tx = tx.clone();
            tokio::spawn(async move {
                if hangs {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    return;
                }
                let status = status.expect("status behavior");
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut header_end = None;
                let mut content_length = None;
                loop {
                    let read = socket.read(&mut chunk).await.unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                    if header_end.is_none() {
                        if let Some(position) =
                            buffer.windows(4).position(|window| window == b"\r\n\r\n")
                        {
                            let end = position + 4;
                            header_end = Some(end);
                            let head = String::from_utf8_lossy(&buffer[..end]);
                            for line in head.lines() {
                                if let Some((name, value)) = line.split_once(':') {
                                    if name.eq_ignore_ascii_case("content-length") {
                                        content_length = value.trim().parse::<usize>().ok();
                                    }
                                }
                            }
                        }
                    }
                    if let (Some(end), Some(length)) = (header_end, content_length) {
                        if buffer.len() >= end + length {
                            break;
                        }
                    }
                }
                let head_end = header_end.unwrap_or_else(|| buffer.len().min(4));
                let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
                let body = if buffer.len() > head_end {
                    String::from_utf8_lossy(&buffer[head_end..]).into_owned()
                } else {
                    String::new()
                };
                let _ = tx.send(CapturedRequest { head, body });
                let response =
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (format!("http://{addr}/api/webhooks/1/test-token"), rx)
}

async fn next_request(rx: &mut mpsc::UnboundedReceiver<CapturedRequest>) -> CapturedRequest {
    timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("webhook request within timeout")
        .expect("webhook request")
}

#[tokio::test]
async fn visible_comment_pings_discord_user() {
    let (url, mut rx) = spawn_webhook(Behavior::Status("204 No Content"));
    let app = TestApp::new_with_discord(url, TEST_USER_ID);

    let fields = app.fields(PAGE, "ada", "hello\n  world");
    let response = app.post_form("/comment", &fields, false).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);

    let request = next_request(&mut rx).await;
    assert_eq!(
        request.request_line(),
        "POST /api/webhooks/1/test-token HTTP/1.1"
    );
    assert!(request.content_type().starts_with("application/json"));
    let json = request.json();
    let content = json["content"].as_str().expect("content text");
    assert!(content.starts_with(&format!("<@{TEST_USER_ID}> New comment from **ada**")));
    assert!(content.contains("hello world"));
    assert!(content.contains("[post](https://blog.test/blog/post/)"));
    assert!(content.contains("[thread](https://comments.test/thread?page=/blog/post/)"));
    assert_eq!(json["allowed_mentions"]["parse"], serde_json::json!([]));
    assert_eq!(
        json["allowed_mentions"]["users"],
        serde_json::json!([TEST_USER_ID])
    );
}

#[tokio::test]
async fn pending_comment_also_notifies_and_notes_moderation() {
    let (url, mut rx) = spawn_webhook(Behavior::Status("204 No Content"));
    let app = TestApp::new_with_discord(url, TEST_USER_ID);

    let fields = app.fields(PAGE, "ada", "check https://spam.example deals");
    let response = app.post_form("/comment", &fields, false).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert!(response.location().contains("pending=1"));

    let request = next_request(&mut rx).await;
    let content = request.json()["content"]
        .as_str()
        .expect("content text")
        .to_owned();
    assert!(content.contains("New comment awaiting moderation from **ada**"));
    assert!(content.contains("spam.example"));
}

#[tokio::test]
async fn rejected_rate_limited_and_honeypot_posts_do_not_notify() {
    let (url, mut rx) = spawn_webhook(Behavior::Status("204 No Content"));
    let app = TestApp::new_with_discord(url, TEST_USER_ID);

    let mut honeypot = app.fields(PAGE, "bot", "buy things");
    honeypot.push(("website".to_owned(), "https://spam.example".to_owned()));
    let response = app.post_form("/comment", &honeypot, false).await;
    assert_eq!(response.status, StatusCode::UNPROCESSABLE_ENTITY);

    let mut bad_token = app.fields(PAGE, "ada", "never stored");
    for (key, value) in &mut bad_token {
        if key == "token" {
            value.push_str("tampered");
        }
    }
    let response = app.post_form("/comment", &bad_token, false).await;
    assert_eq!(response.status, StatusCode::UNPROCESSABLE_ENTITY);

    for index in 0..5 {
        let fields = app.fields(PAGE, "ada", &format!("comment {index}"));
        let response = app.post_form("/comment", &fields, false).await;
        assert_eq!(response.status, StatusCode::SEE_OTHER);
        next_request(&mut rx).await;
    }
    let blocked = app.fields(PAGE, "ada", "sixth comment");
    let response = app.post_form("/comment", &blocked, false).await;
    assert_eq!(response.status, StatusCode::TOO_MANY_REQUESTS);

    assert!(
        timeout(Duration::from_millis(250), rx.recv())
            .await
            .is_err(),
        "rejected, rate-limited, and honeypot posts must not notify"
    );
}

#[tokio::test]
async fn failing_webhook_does_not_fail_comment_creation() {
    let (url, mut rx) = spawn_webhook(Behavior::Status("500 Internal Server Error"));
    let app = TestApp::new_with_discord(url, TEST_USER_ID);

    let fields = app.fields(PAGE, "ada", "still stored");
    let response = app.post_form("/comment", &fields, false).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert_eq!(app.comment_count(), 1);
    next_request(&mut rx).await;
}

#[tokio::test]
async fn hanging_webhook_does_not_delay_comment_creation() {
    let (url, _rx) = spawn_webhook(Behavior::Hang);
    let app = TestApp::new_with_discord(url, TEST_USER_ID);

    let fields = app.fields(PAGE, "ada", "fast response");
    let response = timeout(
        Duration::from_secs(1),
        app.post_form("/comment", &fields, false),
    )
    .await
    .expect("comment response must not wait for the webhook");
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert_eq!(app.comment_count(), 1);
}
