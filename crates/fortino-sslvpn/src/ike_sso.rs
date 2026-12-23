//! Starts an IPsec gateway's single sign-on over HTTPS, for the IPsec worker.
//!
//! The gateway's certificate is verified like an SSL VPN gateway's: the page the user signs in on
//! is the same server.

use fortino_config::Host;
use fortino_core::ErrorCode;
use fortino_core::worker::Termination;
use fortino_ipsec::{SsoFuture, SsoGateway};
use fortino_proto_sslvpn::identity::{self, Body, ClientIdentity};
use fortino_proto_sslvpn::saml;
use zeroize::Zeroizing;

use crate::Trust;
use crate::transport::Gateway;

/// [`SsoGateway`] with this crate's TLS transport.
#[derive(Debug, Clone)]
pub struct HttpsSso {
    /// What the gateway's certificate must chain to, or its pins.
    pub trust: Trust,
    /// Client headers.
    pub identity: ClientIdentity,
}

impl SsoGateway for HttpsSso {
    fn start<'a>(
        &'a self,
        host: &'a Host,
        port: u16,
        uid: &'a str,
        callback_port: u16,
    ) -> SsoFuture<'a> {
        Box::pin(async move {
            let failed = |f: crate::Failure| Termination {
                code: Some(f.code()),
                message: format!("single sign-on (port {port}): {}", f.message()),
            };
            let mut gw = Gateway::new(host.clone(), port, &self.trust).map_err(failed)?;
            let form = Zeroizing::new(saml::ike_start_form(uid, callback_port));
            let req = identity::build(
                &self.identity,
                "POST",
                saml::IKE_START_PATH,
                &gw.host_header(),
                &[],
                Some(Body::form(form)),
            );
            let r = gw.exchange(&req).await.map_err(failed)?;
            tracing::info!(status = r.status, "single sign-on start");
            saml::ike_ticket(&r.text())
                .map(str::to_owned)
                .ok_or_else(|| Termination {
                    code: Some(ErrorCode::BackendFailure),
                    message: format!(
                        "the gateway did not start a single sign-on (HTTP {})",
                        r.status
                    ),
                })
        })
    }
}
