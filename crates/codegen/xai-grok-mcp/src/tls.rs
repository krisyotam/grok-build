//! MCP data and OAuth use the same strict TLS policy, including proxy TLS and
//! redirect destinations. Keep OAuth's separate follow/stop redirect behavior.

use std::{sync::Arc, time::Duration};

use futures::StreamExt;
use rmcp::transport::auth::{
    AuthorizationManager, OAuthHttpClient, OAuthHttpClientError, OAuthHttpClientFuture,
    OAuthHttpRedirectPolicy, OAuthHttpRequest,
};

use crate::servers::McpError;

pub(crate) fn http_client_builder() -> Result<reqwest::ClientBuilder, McpError> {
    let config = xai_grok_auth::tls::platform_http_config()
        .map_err(|e| McpError::ClientError(format!("MCP TLS policy: {e}")))?;
    Ok(reqwest::Client::builder().use_preconfigured_tls(config))
}

struct OAuthTransport {
    follow: reqwest::Client,
    stop: reqwest::Client,
}

impl OAuthTransport {
    fn new() -> Result<Self, McpError> {
        let build = |redirect| {
            http_client_builder()?
                .timeout(Duration::from_secs(30))
                .redirect(redirect)
                .build()
                .map_err(|e| McpError::ClientError(format!("MCP OAuth transport: {e}")))
        };
        Ok(Self {
            follow: build(reqwest::redirect::Policy::default())?,
            stop: build(reqwest::redirect::Policy::none())?,
        })
    }

    fn client(
        &self,
        policy: OAuthHttpRedirectPolicy,
    ) -> Result<&reqwest::Client, OAuthHttpClientError> {
        match policy {
            OAuthHttpRedirectPolicy::Follow => Ok(&self.follow),
            OAuthHttpRedirectPolicy::Stop => Ok(&self.stop),
            _ => Err(OAuthHttpClientError::new(
                "unsupported OAuth redirect policy",
            )),
        }
    }
}

impl OAuthHttpClient for OAuthTransport {
    fn execute(&self, operation: OAuthHttpRequest) -> OAuthHttpClientFuture<'_> {
        Box::pin(async move {
            let client = self.client(operation.redirect_policy)?;
            let request = reqwest::Request::try_from(operation.request)
                .map_err(|e| OAuthHttpClientError::new(e.to_string()))?;
            let response = client
                .execute(request)
                .await
                .map_err(|e| OAuthHttpClientError::new(e.to_string()))?;
            buffered_response(response).await
        })
    }
}

// Match rmcp 2.1's response limit, raw status/headers and streaming body handling.
async fn buffered_response(
    response: reqwest::Response,
) -> Result<oauth2::HttpResponse, OAuthHttpClientError> {
    const LIMIT: usize = 1024 * 1024;
    let mut result = http::Response::builder()
        .status(response.status())
        .version(response.version());
    for (name, value) in response.headers() {
        result = result.header(name, value);
    }
    let mut stream = response.bytes_stream();
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| OAuthHttpClientError::new(e.to_string()))?;
        if chunk.len() > LIMIT - body.len() {
            return Err(OAuthHttpClientError::new(format!(
                "OAuth HTTP response body exceeds {LIMIT} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    result
        .body(body)
        .map_err(|e| OAuthHttpClientError::new(e.to_string()))
}

pub(crate) async fn authorization_manager(url: &str) -> Result<AuthorizationManager, McpError> {
    AuthorizationManager::new_with_oauth_http_client(url, Arc::new(OAuthTransport::new()?))
        .await
        .map_err(|e| McpError::ClientError(format!("MCP OAuth manager: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oauth_response_preserves_redirect_and_duplicate_headers_without_io() {
        let response = http::Response::builder()
            .status(307)
            .header("location", "https://example.com/token")
            .header("set-cookie", "a=1")
            .header("set-cookie", "b=2")
            .body(reqwest::Body::from("synthetic OAuth fixture"))
            .unwrap();
        let response = buffered_response(response.into()).await.unwrap();
        assert_eq!(response.status(), 307);
        assert_eq!(response.headers()["location"], "https://example.com/token");
        assert_eq!(response.headers().get_all("set-cookie").iter().count(), 2);
        assert_eq!(response.body(), b"synthetic OAuth fixture");
        let response = http::Response::new(reqwest::Body::from(vec![0; 1024 * 1024 + 1]));
        assert!(
            buffered_response(response.into())
                .await
                .unwrap_err()
                .to_string()
                .contains("exceeds")
        );
    }

    #[tokio::test]
    async fn manager_uses_injected_transport_before_any_auth_operation() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Offline(Arc<AtomicUsize>);
        impl OAuthHttpClient for Offline {
            fn execute(&self, _: OAuthHttpRequest) -> OAuthHttpClientFuture<'_> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Err(OAuthHttpClientError::new("synthetic offline transport")) })
            }
        }
        // Inject an in-memory transport before construction. The pinned SDK
        // initializes only in-memory stores; no ambient provider is consulted.
        let calls = Arc::new(AtomicUsize::new(0));
        let manager = AuthorizationManager::new_with_oauth_http_client(
            "https://example.com/mcp",
            Arc::new(Offline(calls.clone())),
        )
        .await
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(manager.discover_metadata().await.is_err());
        assert!(calls.load(Ordering::SeqCst) > 0);
    }

    #[test]
    fn oauth_redirect_modes_use_distinct_strict_clients() {
        let transport = OAuthTransport::new().unwrap();
        assert!(!std::ptr::eq(
            transport.client(OAuthHttpRedirectPolicy::Follow).unwrap(),
            transport.client(OAuthHttpRedirectPolicy::Stop).unwrap(),
        ));
    }
}
