use super::*;
use crate::{
    SecretIdentity,
    invitation::tests::{owner_profile, signed_response},
    management::tests::{answering_vps, certificate, client_at},
};
use sirinvpn_protocol::{ApiEnvelope, DeviceId, InvitationCreateBody, MemberId};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct MemorySecrets(Mutex<HashMap<String, SecretIdentity>>);

impl SecretStore for MemorySecrets {
    fn put(&self, reference: &str, secret: &SecretIdentity) -> Result<(), SecretStoreError> {
        let mut secrets = self.0.lock().unwrap();
        secrets.insert(reference.into(), secret.clone());
        Ok(())
    }
    fn get(&self, reference: &str) -> Result<SecretIdentity, SecretStoreError> {
        let secrets = self.0.lock().unwrap();
        secrets
            .get(reference)
            .cloned()
            .ok_or(SecretStoreError::NotFound)
    }
    fn delete(&self, reference: &str) -> Result<(), SecretStoreError> {
        self.0.lock().unwrap().remove(reference);
        Ok(())
    }
}

/// The server-sync part of a VPS where every device belongs to one person.
struct Vps {
    profile: ServerProfile,
    name: Option<String>,
    devices: Vec<(&'static str, DeviceId, Option<String>)>,
    shares: Vec<(DeviceId, ServerShare)>,
    invitations: usize,
}

struct RunningVps {
    state: Arc<Mutex<Vps>>,
    certificate: String,
    url: String,
}

async fn vps(name: &str, devices: &[&'static str]) -> RunningVps {
    let (mut profile, private_key) = owner_profile();
    profile.name = name.into();
    profile.role = ServerRole::Member;
    profile.administrator = true;
    let state = Arc::new(Mutex::new(Vps {
        profile,
        name: None,
        devices: devices
            .iter()
            .map(|name| (*name, DeviceId::new(), None))
            .collect(),
        shares: Vec::new(),
        invitations: 0,
    }));
    let (cert, key) = certificate();
    let certificate = cert.pem();
    let handler = state.clone();
    let url = answering_vps(cert, key, move |request, body| {
        fn reply<T: Serialize>(payload: T) -> Option<String> {
            Some(serde_json::to_string(&ApiEnvelope::new(payload)).unwrap())
        }
        let mut vps = handler.lock().unwrap();
        let (method, path) = request.split_once(' ').unwrap();
        let (caller, path) = path[1..].split_once('/').unwrap();
        let caller = vps
            .devices
            .iter()
            .position(|device| device.0 == caller)
            .expect("only enrolled devices connect");
        let own = vps.devices[caller].1;
        match (method, path) {
            ("GET", "v1/server-sync") => reply(ServerSyncSnapshot {
                server_name: vps.name.clone(),
                installed_name: "Installed".into(),
                own_device_id: own,
                devices: vps
                    .devices
                    .iter()
                    .filter_map(|(name, id, key)| {
                        Some(ServerSyncDevice {
                            device_id: *id,
                            name: (*name).into(),
                            sync_key: key.clone()?,
                        })
                    })
                    .collect(),
                shares: vps
                    .shares
                    .iter()
                    .filter(|(recipient, _)| *recipient == own)
                    .map(|(_, share)| share.clone())
                    .collect(),
            }),
            ("PUT", "v1/server-sync/key") => {
                let request: ServerSyncKeyRequest = serde_json::from_slice(body).unwrap();
                vps.devices[caller].2 = Some(request.sync_key);
                reply(())
            }
            ("PUT", "v1/server-sync/name") => {
                let request: ServerNameRequest = serde_json::from_slice(body).unwrap();
                vps.name = Some(request.name);
                reply(())
            }
            ("POST", "v1/server-sync/shares") => {
                let request: ServerShareRequest = serde_json::from_slice(body).unwrap();
                let share = ServerShare {
                    id: ServerShareId::new(),
                    sealed: request.sealed,
                    expires_at_unix: request.expires_at_unix,
                };
                vps.shares.push((request.recipient, share));
                reply(())
            }
            ("DELETE", path) => {
                let id = path.rsplit('/').next().unwrap();
                vps.shares.retain(|(_, share)| share.id.to_string() != id);
                reply(())
            }
            ("GET", "v1/membership") => {
                let member = MemberId::new();
                reply(serde_json::json!({
                    "members": [{
                        "id": member, "name": "Person", "role": "member", "administrator": true,
                        "suspended": false,
                        "devices": [{"id": own, "member_id": member, "name": "x",
                            "client_tunnel_address": "10.77.0.2"}],
                    }],
                    "active_invitations": [],
                }))
            }
            ("POST", "v1/invitations") => {
                let body: InvitationCreateBody = serde_json::from_slice(body).unwrap();
                vps.invitations += 1;
                reply(signed_response(&vps.profile, &body.request, &private_key))
            }
            other => panic!("unexpected request {other:?}"),
        }
    })
    .await;
    RunningVps {
        state,
        certificate,
        url,
    }
}

struct Device {
    name: &'static str,
    paths: ClientPaths,
    secrets: MemorySecrets,
    _directory: tempfile::TempDir,
}

impl Device {
    fn new(name: &'static str, servers: &[&RunningVps]) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let paths = ClientPaths::under(directory.path().join("config"));
        for server in servers {
            let profile = server.state.lock().unwrap().profile.clone();
            paths.profile_store().insert(profile).unwrap();
        }
        Self {
            name,
            paths,
            secrets: MemorySecrets::default(),
            _directory: directory,
        }
    }
    async fn sync(&self, server: &RunningVps) {
        let client = client_at(&server.certificate, format!("{}/{}", server.url, self.name));
        let id = server.state.lock().unwrap().profile.id;
        sync_with(&self.paths, &self.secrets, &client, id)
            .await
            .unwrap();
    }
    fn overview(&self) -> ServerSyncOverview {
        overview_with(&self.paths, &self.secrets).unwrap()
    }
    fn rename(&self, server: &RunningVps, name: &str) {
        let id = server.state.lock().unwrap().profile.id;
        self.paths
            .profile_store()
            .update_presentation(id, Some(name.into()), None)
            .unwrap();
    }
    fn server_name(&self) -> String {
        self.paths.profile_store().load().unwrap()[0].name.clone()
    }
}

fn states(overview: &ServerSyncOverview) -> Vec<PendingState> {
    overview.devices[0]
        .missing
        .iter()
        .map(|item| item.state)
        .collect()
}

/// The reported case: the phone is only on Hollanda and has to receive İstanbul from the PC.
#[tokio::test]
async fn an_approved_device_receives_the_server_it_lacks() {
    let istanbul = vps("Istanbul", &["pc"]).await;
    let hollanda = vps("Hollanda", &["pc", "phone"]).await;
    let pc = Device::new("pc", &[&istanbul, &hollanda]);
    let phone = Device::new("phone", &[&hollanda]);
    phone.sync(&hollanda).await;
    pc.sync(&hollanda).await;

    // Listed, but nothing is created before the person approves the phone's key.
    pc.sync(&istanbul).await;
    let waiting = pc.overview();
    assert_eq!(
        Some(&waiting.devices[0].code),
        phone.overview().code.as_ref()
    );
    assert!(!waiting.devices[0].trusted);
    assert_eq!(istanbul.state.lock().unwrap().invitations, 0);
    assert!(matches!(
        set_sync_device_trust(&pc.paths, "unknown key", true),
        Err(ServerSyncError::NotFound)
    ));

    set_sync_device_trust(&pc.paths, &waiting.devices[0].key, true).unwrap();
    assert_eq!(states(&pc.overview()), [PendingState::Prepare]);
    pc.sync(&istanbul).await;
    pc.sync(&istanbul).await;
    assert_eq!(istanbul.state.lock().unwrap().invitations, 1);
    assert_eq!(states(&pc.overview()), [PendingState::Deliver]);
    pc.sync(&hollanda).await;
    pc.sync(&hollanda).await;
    assert_eq!(states(&pc.overview()), [PendingState::Sent]);
    {
        let state = hollanda.state.lock().unwrap();
        assert_eq!(state.shares.len(), 1);
        assert!(!state.shares[0].1.sealed.contains("sir"));
    }

    phone.sync(&hollanda).await;
    assert!(hollanda.state.lock().unwrap().shares.is_empty());
    let received = &phone.overview().incoming;
    assert_eq!(received.len(), 1);
    assert_eq!(
        (received[0].name.as_str(), received[0].sender_name.as_str()),
        ("Istanbul", "pc")
    );
    // The phone never approved the PC, so it shows the PC's code to compare.
    assert_eq!(received[0].sender_code, pc.overview().code);
    let code = code_with(&phone.paths, &phone.secrets, received[0].id).unwrap();
    let invitation = DecodedInvitation::decode(&code).unwrap();
    let istanbul_profile = istanbul.state.lock().unwrap().profile.clone();
    assert_eq!(invitation.server_id(), istanbul_profile.id);
    assert_eq!(invitation.device_name(), "phone");
    // The code is a secret: the file at rest holds only its sealed form.
    let stored = std::fs::read_to_string(phone.paths.configuration_directory.join(STATE_FILE));
    assert!(!stored.unwrap().contains(code.as_str()));

    // Added on the phone: the offer and the PC's note both disappear.
    phone
        .paths
        .profile_store()
        .insert(istanbul_profile)
        .unwrap();
    assert!(phone.overview().incoming.is_empty());
    let joined = ("phone", DeviceId::new(), None);
    istanbul.state.lock().unwrap().devices.push(joined);
    phone.sync(&istanbul).await;
    pc.sync(&istanbul).await;
    assert!(states(&pc.overview()).is_empty());

    // Removed from a server: no longer approved, and not invited straight back.
    istanbul.state.lock().unwrap().devices.pop();
    pc.sync(&istanbul).await;
    assert!(!pc.overview().devices[0].trusted);
    assert_eq!(istanbul.state.lock().unwrap().invitations, 1);
}

#[tokio::test]
async fn names_follow_the_managers_rename() {
    let server = vps("Installed", &["pc", "phone"]).await;
    let pc = Device::new("pc", &[&server]);
    let phone = Device::new("phone", &[&server]);
    pc.sync(&server).await;
    assert_eq!(server.state.lock().unwrap().name, None);
    pc.rename(&server, "Istanbul");
    pc.sync(&server).await;
    phone.sync(&server).await;
    assert_eq!(phone.server_name(), "Istanbul");
    phone.rename(&server, "Home");
    phone.sync(&server).await;
    pc.sync(&server).await;
    assert_eq!(pc.server_name(), "Home");

    // Without manager rights a rename stays local, until the shared name changes again.
    let snapshot = |name: Option<&str>| ServerSyncSnapshot {
        server_name: name.map(Into::into),
        installed_name: "Installed".into(),
        own_device_id: DeviceId::new(),
        devices: Vec::new(),
        shares: Vec::new(),
    };
    for (local, seen, shared, step) in [
        ("Mine", None, None, NameStep::Keep),
        ("Mine", Some("Home"), Some("Home"), NameStep::Keep),
        (
            "Mine",
            Some("Home"),
            Some("New"),
            NameStep::Adopt("New".into()),
        ),
    ] {
        assert_eq!(name_step(local, seen, &snapshot(shared), false), step);
    }
}

#[test]
fn only_the_recipient_opens_a_share_and_learns_who_sent_it() {
    let identity = || LocalIdentity::generate("Seal").unwrap();
    let (sender, recipient, stranger) = (identity(), identity(), identity());
    let payload = SharePayload {
        name: "Istanbul".into(),
        code: "code".into(),
    };
    let sealed = seal(
        &sender.secret.wireguard_private_key,
        &recipient.public.wireguard_public_key,
        &payload,
    )
    .unwrap();
    let opened = open(&recipient.secret.wireguard_private_key, &sealed).unwrap();
    assert_eq!(opened.sender, sender.public.wireguard_public_key);
    assert_eq!(opened.payload.code, "code");
    assert!(open(&stranger.secret.wireguard_private_key, &sealed).is_err());
    // Claiming another sender, or changing any byte, breaks it.
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let bytes = STANDARD.decode(&sealed).unwrap();
    let forged = [
        STANDARD
            .decode(&stranger.public.wireguard_public_key)
            .unwrap()
            .as_slice(),
        &bytes[32..],
    ]
    .concat();
    let mut changed = bytes.clone();
    *changed.last_mut().unwrap() ^= 1;
    for bad in [forged, changed, bytes[..40].to_vec(), Vec::new()] {
        let bad = STANDARD.encode(bad);
        assert!(open(&recipient.secret.wireguard_private_key, &bad).is_err());
    }
    // An all-zero key would make the shared secret public.
    let zero = STANDARD.encode([0_u8; 32]);
    assert!(seal(&sender.secret.wireguard_private_key, &zero, &payload).is_err());
    let code = key_code(&sender.public.wireguard_public_key);
    assert_eq!(code.len(), 23);
    assert_ne!(code, key_code(&stranger.public.wireguard_public_key));
}
