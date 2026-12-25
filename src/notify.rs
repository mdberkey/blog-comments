use std::fmt;
use std::time::Duration;

use serde::Serialize;
use tracing::warn;

use crate::config::Config;
use crate::models::CommentStatus;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const EXCERPT_CHARS: usize = 180;

pub struct DiscordNotifier {
    client: reqwest::Client,
    webhook_url: String,
    user_id: String,
}

impl fmt::Debug for DiscordNotifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscordNotifier")
            .field("webhook_url", &"[redacted]")
            .field("user_id", &self.user_id)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct CommentAlert {
    pub page: String,
    pub author: String,
    pub body: String,
    pub status: CommentStatus,
}

#[derive(Debug, Serialize)]
struct WebhookPayload {
    content: String,
    allowed_mentions: AllowedMentions,
}

#[derive(Debug, Serialize)]
struct AllowedMentions {
    parse: [String; 0],
    users: [String; 1],
}

impl DiscordNotifier {
    pub fn from_config(config: &Config) -> Option<Self> {
        let webhook_url = config.discord_webhook_url.as_deref()?;
        let user_id = config.discord_notify_user_id.as_deref()?;
        let client = match reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
        {
            Ok(client) => client,
            Err(_) => {
                warn!("could not initialize Discord comment notifier");
                return None;
            }
        };
        Some(Self {
            client,
            webhook_url: webhook_url.to_owned(),
            user_id: user_id.to_owned(),
        })
    }

    pub async fn notify_comment(&self, config: &Config, alert: CommentAlert) {
        let payload = build_payload(&self.user_id, config, &alert);
        let response = self
            .client
            .post(&self.webhook_url)
            .json(&payload)
            .send()
            .await;
        // Never log the URL, reqwest errors, or response bodies.
        match response {
            Ok(response) if response.status().is_success() => {}
            Ok(response) => {
                warn!(
                    status = response.status().as_u16(),
                    "discord comment notification failed"
                );
            }
            Err(_) => warn!("discord comment notification request failed"),
        }
    }
}

fn build_payload(user_id: &str, config: &Config, alert: &CommentAlert) -> WebhookPayload {
    let status = match alert.status {
        CommentStatus::Pending => " awaiting moderation",
        CommentStatus::Visible | CommentStatus::Deleted => "",
    };
    let content = format!(
        "<@{user_id}> New comment{status} from **{}** on [post]({}): {} ([thread]({}))",
        alert.author,
        config.post_url(&alert.page),
        excerpt(&alert.body),
        config.thread_url(&alert.page),
    );
    WebhookPayload {
        content,
        allowed_mentions: AllowedMentions {
            parse: [],
            users: [user_id.to_owned()],
        },
    }
}

fn excerpt(body: &str) -> String {
    let normalized = body.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.chars().count() <= EXCERPT_CHARS {
        return normalized;
    }
    let mut shortened: String = normalized.chars().take(EXCERPT_CHARS - 3).collect();
    shortened.push_str("...");
    shortened
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::path::PathBuf;

    fn config() -> Config {
        Config {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
            database_path: PathBuf::from("/tmp/comments.db"),
            public_url: "https://comments.test".to_owned(),
            base_path: String::new(),
            site_origin: "https://blog.test".to_owned(),
            site_css_url: "https://blog.test/style.css".to_owned(),
            admin_user: "admin".to_owned(),
            admin_password_hash: String::new(),
            secret_key: [0; 32],
            trust_proxy: true,
            moderate_links: false,
            pending_keywords: Vec::new(),
            discord_webhook_url: Some("https://discord.test/webhook/secret".to_owned()),
            discord_notify_user_id: Some("123456789012345678".to_owned()),
        }
    }

    fn alert(status: CommentStatus) -> CommentAlert {
        CommentAlert {
            page: "/blog/post/".to_owned(),
            author: "ada".to_owned(),
            body: "hello\n  world".to_owned(),
            status,
        }
    }

    #[test]
    fn payload_pings_only_the_configured_user() {
        let cfg = config();
        let payload = build_payload("123456789012345678", &cfg, &alert(CommentStatus::Visible));
        let value = serde_json::to_value(&payload).expect("serialize payload");
        let content = value["content"].as_str().expect("content string");
        assert!(content.starts_with("<@123456789012345678> New comment from **ada**"));
        assert!(content.contains("hello world"));
        assert!(content.contains("[post](https://blog.test/blog/post/)"));
        assert!(content.contains("[thread](https://comments.test/thread?page=/blog/post/)"));
        assert_eq!(value["allowed_mentions"]["parse"], serde_json::json!([]));
        assert_eq!(
            value["allowed_mentions"]["users"],
            serde_json::json!(["123456789012345678"])
        );
    }

    #[test]
    fn pending_comments_are_labeled_as_awaiting_moderation() {
        let cfg = config();
        let payload = build_payload("123456789012345678", &cfg, &alert(CommentStatus::Pending));
        let value = serde_json::to_value(&payload).expect("serialize payload");
        let content = value["content"].as_str().expect("content string");
        assert!(content.contains("New comment awaiting moderation from **ada**"));
    }

    #[test]
    fn excerpt_collapses_whitespace_and_truncates_on_char_boundaries() {
        assert_eq!(excerpt("  hello\n\tworld  "), "hello world");
        let long = "🦀".repeat(EXCERPT_CHARS + 10);
        let shortened = excerpt(&long);
        assert_eq!(shortened.chars().count(), EXCERPT_CHARS);
        assert!(shortened.ends_with("..."));
        assert_eq!(
            shortened.chars().filter(|c| *c == '🦀').count(),
            EXCERPT_CHARS - 3
        );
    }

    #[test]
    fn debug_output_redacts_the_webhook_url() {
        let notifier = DiscordNotifier::from_config(&config()).expect("notifier enabled");
        let debug = format!("{notifier:?}");
        assert!(!debug.contains("discord.test"));
        assert!(!debug.contains("webhook/secret"));
        assert!(debug.contains("[redacted]"));
    }
}
