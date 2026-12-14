//! On-demand async AI requests. Local loopback default; remote HTTPS needs explicit opt-in.
use crossbeam_channel::{bounded, Receiver};
use serde_json::json;
use std::time::Duration;

/// Only loopback HTTP is allowed without explicit remote opt-in.
/// Never trust `starts_with("http://localhost:")`: URL userinfo and redirects can
/// otherwise send a private diagnostic summary to an unrelated remote host.
pub fn endpoint_is_permitted(endpoint: &str, allow_remote: bool) -> bool {
    let Ok(parsed) = url::Url::parse(endpoint) else {
        return false;
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    if parsed.fragment().is_some() {
        return false;
    }
    match (parsed.scheme(), parsed.host_str()) {
        ("http", Some("localhost" | "127.0.0.1" | "[::1]" | "::1")) => true,
        ("https", Some(host)) if allow_remote && !host.is_empty() => true,
        _ => false,
    }
}

pub fn request_explanation(
    endpoint: String,
    model: String,
    redacted_prompt: String,
    allow_remote: bool,
) -> Receiver<Result<String, String>> {
    request_explanation_checked(endpoint, model, redacted_prompt, allow_remote, false, None)
}

pub fn request_explanation_checked(
    endpoint: String,
    model: String,
    redacted_prompt: String,
    allow_remote: bool,
    safe_mode: bool,
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> Receiver<Result<String, String>> {
    let (tx, rx) = bounded(1);
    if safe_mode {
        let _ = tx.send(Err(
            "AI network requests are blocked while Safe Mode is active.".into(),
        ));
        return rx;
    }
    std::thread::spawn(move || {
        if cancel
            .as_ref()
            .is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire))
        {
            let _ = tx.send(Err("AI request cancelled before dispatch.".into()));
            return;
        }
        if !endpoint_is_permitted(&endpoint, allow_remote) {
            let _ = tx.send(Err(
                "Endpoint blocked: use loopback HTTP or explicitly authorized HTTPS".into(),
            ));
            return;
        }
        let Ok(parsed) = url::Url::parse(&endpoint) else {
            let _ = tx.send(Err("Invalid AI endpoint URL.".into()));
            return;
        };
        let local = parsed.scheme() == "http";
        // Do not follow redirects (including 127.0.0.1 -> remote HTTPS).
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(30))
            .redirects(0)
            .build();
        let mut request = agent.post(&endpoint);
        if !local {
            let Some(key) = crate::windows::credentials::read_api_token() else {
                let _ = tx.send(Err("No API key in Windows Credential Manager".into()));
                return;
            };
            request = request.set("Authorization", &format!("Bearer {key}"));
        }
        let body = if local {
            json!({"model": model, "prompt": redacted_prompt, "stream": false})
        } else {
            json!({"model": model, "messages": [{"role":"user", "content": redacted_prompt}]})
        };
        if cancel
            .as_ref()
            .is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire))
        {
            let _ = tx.send(Err("AI request cancelled.".into()));
            return;
        }
        let result = request
            .send_json(body)
            .map_err(|e| e.to_string())
            .and_then(|r| {
                const MAX_AI_RESPONSE_BYTES: u64 = 2 * 1024 * 1024;
                use std::io::Read;
                let mut raw = Vec::new();
                r.into_reader()
                    .take(MAX_AI_RESPONSE_BYTES + 1)
                    .read_to_end(&mut raw)
                    .map_err(|e| e.to_string())?;
                if raw.len() as u64 > MAX_AI_RESPONSE_BYTES {
                    return Err("AI response exceeded 2 MiB safety limit.".to_string());
                }
                serde_json::from_slice::<serde_json::Value>(&raw).map_err(|e| e.to_string())
            })
            .and_then(|v| {
                let text = if local {
                    v.get("response").and_then(|x| x.as_str())
                } else {
                    v.pointer("/choices/0/message/content")
                        .and_then(|x| x.as_str())
                };
                text.map(str::to_owned)
                    .ok_or_else(|| "AI reply did not contain expected text".to_string())
            });
        if cancel
            .as_ref()
            .is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire))
        {
            return;
        }
        let _ = tx.send(result);
    });
    rx
}
