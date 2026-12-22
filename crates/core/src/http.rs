//! HTTP requests: the panel's API through the tunnel, GitHub, and the checks of the subscription address.
use anyhow::{anyhow, Result};
use rustls::crypto::{ring, CryptoProvider};
use std::{
    sync::{Arc, LazyLock},
    time::Duration,
};
use ureq::{
    tls::{TlsConfig, TlsProvider},
    Agent,
};

pub fn provider() -> Arc<CryptoProvider> {
    #[allow(deprecated)] // the panels and GitHub speak ordinary TLS; aws-lc would need a C toolchain on every system
    static P: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| Arc::new(ring::default_provider()));
    P.clone()
}

/// `verify: false` is for the panel only: it is reached through an SSH tunnel (authenticated by the pinned host key) on
/// 127.0.0.1, so no proxy of the system is used either.
pub fn agent(timeout: Duration, verify: bool) -> Agent {
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(provider())
        .disable_verification(!verify)
        .build();
    let mut b = Agent::config_builder()
        .tls_config(tls)
        .http_status_as_error(false)
        .user_agent("xui-fleet")
        .timeout_connect(Some(timeout))
        .timeout_recv_response(Some(timeout))
        .timeout_recv_body(Some(timeout * 4));
    if !verify {
        b = b.proxy(None).max_redirects(0);
    }
    b.build().new_agent()
}

pub enum Body<'a> {
    None,
    Json(String),
    Form(&'a [(&'a str, &'a str)]),
}

pub struct Reply {
    pub status: u16,
    headers: ureq::http::HeaderMap,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<String> {
        Some(self.headers.get(name)?.to_str().ok()?.to_owned())
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// One request; an error means there was no answer at all.
pub fn send(
    agent: &Agent,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Body,
) -> Result<Reply> {
    let mut req = ureq::http::Request::builder().method(method).uri(url);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let data = match body {
        Body::None => String::new(),
        Body::Json(text) => {
            req = req.header("Content-Type", "application/json");
            text
        }
        Body::Form(fields) => {
            req = req.header("Content-Type", "application/x-www-form-urlencoded");
            url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(fields)
                .finish()
        }
    };
    let res = if method == "GET" || method == "DELETE" {
        agent.run(req.body(())?)
    } else {
        agent.run(req.body(data)?)
    };
    let mut res = res.map_err(|e| anyhow!("{e}"))?;
    let status = res.status().as_u16();
    let headers = res.headers().clone();
    let body = res
        .body_mut()
        .with_config()
        .limit(1 << 30)
        .read_to_vec()
        .map_err(|e| anyhow!("{e}"))?;
    Ok(Reply {
        status,
        headers,
        body,
    })
}
