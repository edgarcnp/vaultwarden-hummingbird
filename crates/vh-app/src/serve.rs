//! Optional tailscale serve configuration and verification for boot.
use std::time::Instant;

use vh_domain::config::Settings;
use vh_domain::ctx::Cancel;
use vh_domain::process::ProcessHost;

use crate::services::{self, Programs};
use crate::supervise_support::{
    TempFile, Timeouts, log, run_bounded, run_bounded_capture, stage_path,
};

pub(crate) fn serve(
    settings: &Settings,
    host: &dyn ProcessHost,
    programs: &Programs,
    timeouts: &Timeouts,
    cancel: &Cancel,
) -> Result<(), i32> {
    let cancel = cancel.clone();
    let start = Instant::now();
    let remaining = || timeouts.serve.saturating_sub(start.elapsed());
    if let Some(clear) = services::tailscale_serve_clear_spec(settings, programs) {
        let left = remaining();
        if !left.is_zero() && !run_bounded(host, &clear, left, &cancel) {
            if cancel.is_cancelled() {
                return Err(0);
            }
            log("tailscale serve clear failed; continuing with serve");
        }
    }
    let left = remaining();
    let serve_spec = services::tailscale_serve_spec(settings, programs);
    if left.is_zero() || !run_bounded(host, &serve_spec, left, &cancel) {
        log("tailscale serve failed");
        return Err(if cancel.is_cancelled() { 0 } else { 1 });
    }
    let target = format!("http://127.0.0.1:{}", settings.vault_port());
    let mut verified = false;
    for _ in 0..3 {
        if cancel.is_cancelled() || remaining().is_zero() {
            break;
        }
        let Ok(out_path) = stage_path(settings.layout(), "serve-status") else {
            break;
        };
        let temp = TempFile::new(out_path.clone());
        let spec = services::tailscale_serve_status_spec(settings, programs, out_path);
        let left = remaining();
        if left.is_zero() {
            break;
        }
        if let Some(status) = run_bounded_capture(host, &spec, left, &cancel)
            && serve_status_has_proxy(&status, &target)
        {
            verified = true;
            drop(temp);
            break;
        }
        drop(temp);
        let left = remaining();
        if left.is_zero() {
            break;
        }
        std::thread::sleep(timeouts.serve_retry_delay.min(left));
    }
    if !verified {
        log("tailscale serve status did not show the vault target");
        return Err(if cancel.is_cancelled() { 0 } else { 1 });
    }
    Ok(())
}

fn serve_status_has_proxy(status: &str, target: &str) -> bool {
    fn contains_proxy(value: &serde_json::Value, target: &str) -> bool {
        match value {
            serde_json::Value::Object(map) => map.iter().any(|(key, value)| {
                if key == "Proxy" {
                    value.as_str() == Some(target)
                } else {
                    contains_proxy(value, target)
                }
            }),
            serde_json::Value::Array(items) => {
                items.iter().any(|item| contains_proxy(item, target))
            }
            _ => false,
        }
    }
    serde_json::from_str::<serde_json::Value>(status)
        .is_ok_and(|value| contains_proxy(&value, target))
}

#[cfg(test)]
mod tests {
    use super::serve_status_has_proxy;

    #[test]
    fn status_match_requires_an_exact_proxy_value() {
        let target = "http://127.0.0.1:8081";
        let ok = r#"{"Web":{"https://node.tailnet.ts.net:443":{"Handlers":[{"Proxy":"http://127.0.0.1:8081"}]}}}"#;
        assert!(serve_status_has_proxy(ok, target));
        let longer = r#"{"Web":{"https://node.tailnet.ts.net:443":{"Handlers":[{"Proxy":"http://127.0.0.1:80811"}]}}}"#;
        assert!(!serve_status_has_proxy(longer, target));
        assert!(!serve_status_has_proxy("http://127.0.0.1:8081", target));
        assert!(!serve_status_has_proxy(
            "{\"Other\":\"http://127.0.0.1:8081\"}",
            target
        ));
    }
}
