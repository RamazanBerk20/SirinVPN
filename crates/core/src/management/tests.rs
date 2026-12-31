use super::*;
use crate::LocalIdentity;
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) fn client(certificate: &str) -> ManagementClient {
    client_with_timeout(certificate, Some(Duration::from_secs(8)))
}

pub(super) fn client_with_timeout(
    certificate: &str,
    timeout: Option<Duration>,
) -> ManagementClient {
    let owner = LocalIdentity::generate("Local management test").unwrap();
    let profile = serde_json::from_value(serde_json::json!({
        "schema_version": 1, "id": "123e4567-e89b-42d3-a456-426614174000", "name": "Test",
        "endpoint": {"host": "127.0.0.1", "wireguard_port": 51820},
        "client_tunnel_address": "10.77.0.2", "server_tunnel_address": "10.77.0.1",
        "server_wireguard_public_key": owner.public.wireguard_public_key,
        "pinned_server_certificate_pem": certificate,
        "client_management_certificate_pem": owner.public.management_certificate_pem,
        "identity_reference": "test", "role": "owner"
    }))
    .unwrap();
    ManagementClient::with_timeout(&profile, &owner.secret, timeout).unwrap()
}

pub(crate) fn certificate() -> (rcgen::Certificate, KeyPair) {
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let cert = CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    (cert, key)
}

#[tokio::test]
async fn valid_envelopes_and_protocol_rejection_still_work() {
    let (cert, _) = certificate();
    let client = client(&cert.pem());
    let good = http::Response::new(serde_json::to_vec(&ApiEnvelope::new(true)).unwrap());
    assert!(client.decode::<bool>(good.into()).await.unwrap());
    let mut envelope = ApiEnvelope::new(true);
    envelope.api_version = "future".into();
    let future = http::Response::new(serde_json::to_vec(&envelope).unwrap());
    assert!(matches!(
        client.decode::<bool>(future.into()).await,
        Err(ManagementError::ProtocolMismatch)
    ));
}

#[tokio::test]
async fn oversized_bodies_are_rejected_with_and_without_a_content_length() {
    let (cert, _) = certificate();
    let client = client(&cert.pem());
    for status in [200, 403] {
        let body = " ".repeat(MAX_MANAGEMENT_RESPONSE_BYTES + 1);
        let response = http::Response::builder().status(status).body(body).unwrap();
        assert!(matches!(
            client.decode::<bool>(response.into()).await,
            Err(ManagementError::ConnectionFailed)
        ));
    }
    let response = http::Response::builder()
        .header("Content-Length", MAX_MANAGEMENT_RESPONSE_BYTES + 1)
        .body("{}")
        .unwrap();
    assert!(matches!(
        client.decode::<bool>(response.into()).await,
        Err(ManagementError::ConnectionFailed)
    ));
}

pub(super) async fn tls_server(
    cert: rcgen::Certificate,
    key: KeyPair,
    response: &'static [u8],
) -> (String, tokio::task::JoinHandle<()>) {
    let acceptor = tls_acceptor(cert, key);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        if let Ok(mut tls) = acceptor.accept(stream).await {
            let mut request = [0; 8192];
            let _ = tls.read(&mut request).await;
            let _ = tls.write_all(response).await;
            let _ = tls.shutdown().await;
        }
    });
    (format!("https://{address}"), task)
}

fn tls_acceptor(cert: rcgen::Certificate, key: KeyPair) -> tokio_rustls::TlsAcceptor {
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
    .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

#[tokio::test]
async fn management_tls_negotiates_the_hybrid_post_quantum_group() {
    let (cert, key) = certificate();
    let mut client = client(&cert.pem());
    let acceptor = tls_acceptor(cert, key);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    client.base_url = format!("https://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(stream).await.unwrap();
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|group| group.name())
    });
    let _ = client.configuration().await;
    assert_eq!(
        server.await.unwrap(),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
}

#[tokio::test]
async fn idle_management_connections_expire_before_the_server_header_deadline() {
    use tokio::io::{AsyncBufReadExt, BufReader};

    let (cert, key) = certificate();
    let mut client = client(&cert.pem());
    let acceptor = tls_acceptor(cert, key);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    client.base_url = format!("https://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        let mut connection_id = 0;
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            connection_id += 1;
            let acceptor = acceptor.clone();
            connections.spawn(async move {
                let mut tls = BufReader::new(acceptor.accept(stream).await.unwrap());
                let body = serde_json::to_string(&ApiEnvelope::new(connection_id)).unwrap();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                loop {
                    let mut line = String::new();
                    match tls.read_line(&mut line).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) if line == "\r\n" => {
                            if tls.get_mut().write_all(response.as_bytes()).await.is_err() {
                                return;
                            }
                        }
                        Ok(_) => {}
                    }
                }
            });
        }
    });

    // Consecutive reads reuse one TLS connection; a quiet gap retires it before
    // the real VPS's 10-second header timeout can race the next access refresh.
    assert_eq!(client.get::<u32>("/v1/configuration").await.unwrap(), 1);
    assert_eq!(client.get::<u32>("/v1/membership").await.unwrap(), 1);
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(client.get::<u32>("/v1/membership").await.unwrap(), 2);
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn pinned_tls_accepts_only_the_enrolled_certificate_and_never_follows_redirects() {
    let (cert, key) = certificate();
    let client = client(&cert.pem());
    let (url, task) = tls_server(cert, key, b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /redirected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    let response = client.client.get(url).send().await.unwrap();
    assert_eq!(response.status(), 307);
    task.await.unwrap();
    let (impostor, key) = certificate();
    let (url, task) = tls_server(impostor, key, b"").await;
    let error = client.client.get(url).send().await.unwrap_err();
    assert!(matches!(
        crate::diagnostics::request_failure(error),
        ManagementError::DiagnosticTlsFailed
    ));
    task.await.unwrap();
}

/// A network that answers a leak-test address cannot fake the VPS: TLS checks the pinned
/// certificate by its DNS name while the connection goes to the resolved address.
#[tokio::test]
async fn leak_test_requests_verify_the_pin_by_name_at_the_resolved_address() {
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let cert = CertificateParams::new(vec![sirinvpn_protocol::MANAGEMENT_SERVER_NAME.into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let owner = LocalIdentity::generate("Leak test").unwrap();
    let profile: ServerProfile = serde_json::from_value(serde_json::json!({
        "schema_version": 1, "id": "123e4567-e89b-42d3-a456-426614174000", "name": "Test",
        "endpoint": {"host": "127.0.0.1", "wireguard_port": 51820},
        "client_tunnel_address": "10.77.0.2", "server_tunnel_address": "10.77.0.1",
        "server_wireguard_public_key": owner.public.wireguard_public_key,
        "pinned_server_certificate_pem": cert.pem(),
        "client_management_certificate_pem": owner.public.management_certificate_pem,
        "identity_reference": "test", "role": "owner"
    }))
    .unwrap();
    let mut client =
        ManagementClient::for_leak_test(&profile, &owner.secret, "127.0.0.1".parse().unwrap())
            .unwrap();
    let body = serde_json::to_string(&ApiEnvelope::new(LeakTestObservation {
        source_address: "10.77.0.2".parse().unwrap(),
    }))
    .unwrap();
    let response: &'static [u8] = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .leak()
    .as_bytes();
    let (url, task) = tls_server(cert, key, response).await;
    let address = by_name(&url);
    client.base_url = format!("https://{address}");
    assert_eq!(
        client.leak_test_observation().await.unwrap().source_address,
        "10.77.0.2".parse::<IpAddr>().unwrap()
    );
    task.await.unwrap();
    let (impostor, key) = {
        let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let cert = CertificateParams::new(vec![sirinvpn_protocol::MANAGEMENT_SERVER_NAME.into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        (cert, key)
    };
    let (url, task) = tls_server(impostor, key, response).await;
    let address = by_name(&url);
    client.base_url = format!("https://{address}");
    assert!(client.leak_test_observation().await.is_err());
    task.await.unwrap();
}

fn by_name(url: &str) -> String {
    let port = url.rsplit(':').next().unwrap();
    format!("{}:{port}", sirinvpn_protocol::MANAGEMENT_SERVER_NAME)
}

/// Answers each request with the body routed to its "METHOD path" and records the requests.
async fn scripted_vps(
    cert: rcgen::Certificate,
    key: KeyPair,
    routes: Vec<(&'static str, String)>,
) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    let url = answering_vps(cert, key, move |request, _| {
        log.lock().unwrap().push(request.to_owned());
        let reply = routes.iter().find(|(route, _)| *route == request);
        Some(reply.map_or_else(String::new, |(_, reply)| reply.clone()))
    })
    .await;
    (url, seen)
}

/// Answers every request with what `answer` returns for its "METHOD path" and body, or 404.
pub(crate) async fn answering_vps(
    cert: rcgen::Certificate,
    key: KeyPair,
    answer: impl Fn(&str, &[u8]) -> Option<String> + Send + Sync + 'static,
) -> String {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let acceptor = tls_acceptor(cert, key);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let url = format!("https://{address}");
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, answer) = (acceptor.clone(), answer.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut tls = BufReader::new(tls);
                loop {
                    let (mut request, mut line, mut length) = (String::new(), String::new(), 0);
                    if tls.read_line(&mut request).await.unwrap_or(0) == 0 {
                        return;
                    }
                    while tls.read_line(&mut line).await.unwrap_or(0) > 0 && line != "\r\n" {
                        let header = line.to_ascii_lowercase();
                        if let Some(value) = header.strip_prefix("content-length:") {
                            length = value.trim().parse().unwrap();
                        }
                        line.clear();
                    }
                    let mut body = vec![0; length];
                    tls.read_exact(&mut body).await.unwrap();
                    let reply = answer(request.rsplit_once(' ').unwrap().0, &body);
                    let status = if reply.is_some() {
                        "200 OK"
                    } else {
                        "404 Not Found"
                    };
                    let reply = reply.unwrap_or_default();
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{reply}",
                        reply.len()
                    );
                    if tls.get_mut().write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    url
}

/// A client for `url`, whose path tells an `answering_vps` which device is calling.
pub(crate) fn client_at(certificate: &str, url: String) -> ManagementClient {
    let mut client = client(certificate);
    client.base_url = url;
    client
}

#[tokio::test]
async fn a_missing_own_platform_is_reported_once_and_only_to_a_vps_that_stores_platforms() {
    let member = MemberId::new();
    let envelope = |payload| serde_json::to_string(&ApiEnvelope::new(payload)).unwrap();
    let device = |id, platform: Option<&str>| {
        serde_json::json!({"id": id, "member_id": member, "name": "Renamed device",
            "client_tunnel_address": "10.77.0.2", "platform": platform})
    };
    const MEMBERSHIP: &str = "GET /v1/membership";
    const CONFIGURATION: &str = "GET /v1/configuration";
    const REPORT: &str = "PUT /v1/device-platform";
    // Each case polls twice; the second poll in the same app run never asks again.
    for (stored, supported, requests) in [
        (None, false, &[MEMBERSHIP, CONFIGURATION, MEMBERSHIP][..]),
        (
            None,
            true,
            &[MEMBERSHIP, CONFIGURATION, REPORT, MEMBERSHIP][..],
        ),
        (Some("windows"), true, &[MEMBERSHIP, MEMBERSHIP][..]),
    ] {
        let (own, other) = (DeviceId::new(), DeviceId::new());
        let membership = serde_json::json!({"active_invitations": [], "members": [{
            "id": member, "name": "Owner", "role": "owner",
            "devices": [device(own, stored), device(other, None)]}]});
        let configuration = serde_json::json!({
            "api_version": "v1", "interface_name": "sirinvpn0", "tunnel_cidr": "10.77.0.0/24",
            "dns_address": "10.77.0.1", "wireguard_port": 51820, "management_port": 8443,
            "ipv6_tunnel_enabled": false, "device_platforms_enabled": supported});
        let (cert, key) = certificate();
        let mut client = client(&cert.pem());
        let routes = vec![
            (MEMBERSHIP, envelope(membership)),
            (CONFIGURATION, envelope(configuration)),
            (REPORT, envelope(serde_json::Value::Null)),
        ];
        let (url, seen) = scripted_vps(cert, key, routes).await;
        client.base_url = url;
        let snapshot = client
            .membership_with_own_platform(Some(own))
            .await
            .unwrap();
        client
            .membership_with_own_platform(Some(own))
            .await
            .unwrap();
        assert_eq!(*seen.lock().unwrap(), requests);
        let platform = |id| {
            let devices = &snapshot.members[0].devices;
            devices
                .iter()
                .find(|d| d.id == id)
                .unwrap()
                .platform
                .clone()
        };
        let expected = if stored.is_none() && supported {
            DEVICE_PLATFORM
        } else {
            stored
        };
        assert_eq!(platform(own).as_deref(), expected);
        assert_eq!(platform(other), None);
    }
}
