//! Server sync between one person's devices. Every VPS is independent and reachable only through
//! its own tunnel, so a device that manages server B leaves access to B, sealed to the other
//! device, on a server both of them use. The VPS in between cannot read or alter it.
//!
//! A VPS lists the devices, so it could also list one that is not the person's own. Nothing is
//! therefore shared with a device before the person approved its key by comparing its code.

mod seal;
#[cfg(test)]
mod tests;

use crate::{
    ClientPaths, DecodedInvitation, InvitationDraft, InvitationError, InvitationTarget,
    LocalIdentity, ManagementClient, ManagementError, ProfileStoreError, SecretStore,
    SecretStoreError,
};
use seal::{SharePayload, open, seal};
pub(crate) use seal::{key_code, public_key};
use serde::{Deserialize, Serialize};
use sirinvpn_protocol::{
    MAX_SERVER_SHARE_SECONDS, ServerId, ServerNameRequest, ServerProfile, ServerRole, ServerShare,
    ServerShareId, ServerShareRequest, ServerSyncDevice, ServerSyncKeyRequest, ServerSyncSnapshot,
    validate_server_name,
};
use std::{collections::HashMap, io};
use thiserror::Error;
use zeroize::Zeroizing;

const STATE_FILE: &str = "server-sync.json";
const MAX_STATE_BYTES: usize = 4 * 1024 * 1024;
const KEY_REFERENCE: &str = "server-sync";
/// Shares left on the VPS wait there; they expire on their own.
const MAX_INCOMING: usize = 32;

#[derive(Debug, Error)]
pub enum ServerSyncError {
    #[error(transparent)]
    Management(#[from] ManagementError),
    #[error(transparent)]
    Invitation(#[from] InvitationError),
    #[error(transparent)]
    Profile(#[from] ProfileStoreError),
    #[error(transparent)]
    Secret(#[from] SecretStoreError),
    #[error("the server sync file operation failed: {0}")]
    Io(#[from] io::Error),
    #[error("the server sync key could not be used")]
    InvalidKey,
    #[error("the shared server is no longer available")]
    NotFound,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct SyncState {
    #[serde(default)]
    servers: HashMap<ServerId, SyncedServer>,
    /// Keys the person approved on this device.
    #[serde(default)]
    trusted: Vec<String>,
    #[serde(default)]
    outgoing: Vec<Outgoing>,
    #[serde(default)]
    incoming: Vec<Incoming>,
}

/// What the last sync with a server saw.
#[derive(Clone, Default, Serialize, Deserialize)]
struct SyncedServer {
    supported: bool,
    #[serde(default)]
    name: Option<String>,
    /// This person's other devices there.
    #[serde(default)]
    devices: Vec<KnownDevice>,
}

#[derive(Clone, Serialize, Deserialize)]
struct KnownDevice {
    name: String,
    key: String,
}

/// Access this device created on `server_id` for another one.
#[derive(Clone, Serialize, Deserialize)]
struct Outgoing {
    server_id: ServerId,
    recipient: String,
    /// Absent once it was left on a server the recipient uses.
    sealed: Option<String>,
    expires_at_unix: u64,
}

/// Kept sealed: the join code is a secret, and only this device's key opens it.
#[derive(Clone, Serialize, Deserialize)]
struct Incoming {
    id: ServerShareId,
    server_id: ServerId,
    sender: String,
    sender_name: String,
    sealed: String,
    expires_at_unix: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct ServerSyncOverview {
    /// This device's code, for comparing on the other one. Absent before the first sync.
    pub code: Option<String>,
    pub devices: Vec<SyncDevice>,
    pub incoming: Vec<SharedServer>,
    /// Servers whose VPS runs a version without server sync.
    pub unsupported: Vec<ServerId>,
    /// The sync before this overview failed, at least in part; the next one repeats it.
    pub failed: bool,
}

/// Another device of this person that lacks a server this device manages, or is approved.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SyncDevice {
    pub key: String,
    pub name: String,
    pub code: String,
    pub trusted: bool,
    pub missing: Vec<PendingServer>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PendingServer {
    pub server_id: ServerId,
    pub state: PendingState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingState {
    /// This device has to connect to that server once.
    Prepare,
    /// This device has to connect to a server both devices use.
    Deliver,
    /// The other device has to add it.
    Sent,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SharedServer {
    pub id: ServerShareId,
    pub name: String,
    pub host: String,
    pub sender_name: String,
    /// The sending device's code, unless this device already approved it.
    pub sender_code: Option<String>,
    pub expires_at_unix: u64,
}

fn now() -> u64 {
    u64::try_from(crate::unix_now()).unwrap_or(0)
}

fn manages(profile: &ServerProfile) -> bool {
    profile.role == ServerRole::Owner || profile.administrator
}

fn read_state(paths: &ClientPaths) -> Result<SyncState, ServerSyncError> {
    let path = paths.configuration_directory.join(STATE_FILE);
    let mut state: SyncState = match sirinvpn_platform::files::read_bounded(&path, MAX_STATE_BYTES)
    {
        // A damaged file only means approving the devices again.
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => SyncState::default(),
        Err(error) => return Err(error.into()),
    };
    let now = now();
    state.outgoing.retain(|item| item.expires_at_unix > now);
    state.incoming.retain(|item| item.expires_at_unix > now);
    Ok(state)
}

/// The only way to change the file, so an approval during a sync is never overwritten.
fn change_state<T>(
    paths: &ClientPaths,
    change: impl FnOnce(&mut SyncState) -> T,
) -> Result<T, ServerSyncError> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _lock = LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = read_state(paths)?;
    let result = change(&mut state);
    let bytes = serde_json::to_vec(&state).map_err(io::Error::from)?;
    sirinvpn_platform::files::create_private_directory(&paths.configuration_directory)?;
    sirinvpn_platform::files::atomic_write(
        &paths.configuration_directory.join(STATE_FILE),
        &bytes,
        true,
    )?;
    Ok(result)
}

/// The same key on every server, so another device recognizes this one across servers.
fn own_key(
    store: &dyn SecretStore,
    create: bool,
) -> Result<Option<Zeroizing<String>>, ServerSyncError> {
    match store.get(KEY_REFERENCE) {
        Ok(secret) => Ok(Some(Zeroizing::new(secret.wireguard_private_key.clone()))),
        Err(SecretStoreError::NotFound) if create => {
            let identity = LocalIdentity::generate("SirinVPN server sync")
                .map_err(|_| ServerSyncError::InvalidKey)?;
            store.put(KEY_REFERENCE, &identity.secret)?;
            Ok(Some(Zeroizing::new(
                identity.secret.wireguard_private_key.clone(),
            )))
        }
        Err(SecretStoreError::NotFound) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// One exchange with the connected server. Failures after the snapshot do not stop the other
/// steps; the first one is returned.
pub async fn sync_servers(
    paths: &ClientPaths,
    client: &ManagementClient,
    server_id: ServerId,
) -> Result<(), ServerSyncError> {
    sync_with(paths, &paths.secret_store(), client, server_id).await
}

async fn sync_with(
    paths: &ClientPaths,
    store: &dyn SecretStore,
    client: &ManagementClient,
    server_id: ServerId,
) -> Result<(), ServerSyncError> {
    static RUN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _run = RUN.lock().await;
    let profiles = paths.profile_store().load()?;
    let profile = profiles
        .iter()
        .find(|profile| profile.id == server_id)
        .ok_or(ProfileStoreError::NotFound)?;
    let snapshot = match client.server_sync().await {
        Ok(snapshot) => snapshot,
        Err(ManagementError::ServerSyncUnsupported) => {
            return change_state(paths, |state| {
                state.servers.entry(server_id).or_default().supported = false;
            });
        }
        Err(error) => return Err(error.into()),
    };
    let private_key = own_key(store, true)?.ok_or(ServerSyncError::InvalidKey)?;
    let own_public_key = public_key(&private_key)?;
    let published = snapshot.devices.iter().any(|device| {
        device.device_id == snapshot.own_device_id && device.sync_key == own_public_key
    });
    if !published {
        client
            .publish_sync_key(&ServerSyncKeyRequest {
                sync_key: own_public_key,
            })
            .await?;
    }
    change_state(paths, |state| {
        // A server removed from this device says nothing about the others any more.
        state
            .servers
            .retain(|id, _| profiles.iter().any(|profile| profile.id == *id));
        record_devices(state, server_id, &snapshot);
        let known = known_devices(state);
        state
            .trusted
            .retain(|key| known.iter().any(|device| device.key == *key));
    })?;

    let mut result = sync_name(paths, client, profile, &snapshot).await;
    let received = receive(paths, client, &private_key, &snapshot, &profiles).await;
    result = result.and(received);
    // Prepare first: what was created here can only be delivered through another server.
    if manages(profile) {
        result = result.and(prepare(paths, client, &private_key, profile, &snapshot).await);
    }
    result.and(deliver(paths, client, server_id, &snapshot).await)
}

/// An approved device that left a server is not approved any more: it may be lost, and
/// otherwise it would be invited straight back.
fn record_devices(state: &mut SyncState, server_id: ServerId, snapshot: &ServerSyncSnapshot) {
    let devices: Vec<_> = others(snapshot)
        .map(|device| KnownDevice {
            name: device.name.clone(),
            key: device.sync_key.clone(),
        })
        .collect();
    let server = state.servers.entry(server_id).or_default();
    server.supported = true;
    let previous = std::mem::replace(&mut server.devices, devices);
    for gone in previous {
        if !state.servers[&server_id]
            .devices
            .iter()
            .any(|device| device.key == gone.key)
        {
            state.trusted.retain(|key| *key != gone.key);
            state.outgoing.retain(|item| item.recipient != gone.key);
        }
    }
    // The device is here now, so access waiting for it is no longer needed.
    let present: Vec<_> = others(snapshot).map(|device| &device.sync_key).collect();
    state
        .outgoing
        .retain(|item| item.server_id != server_id || !present.contains(&&item.recipient));
}

fn others(snapshot: &ServerSyncSnapshot) -> impl Iterator<Item = &ServerSyncDevice> {
    snapshot
        .devices
        .iter()
        .filter(|device| device.device_id != snapshot.own_device_id)
}

#[derive(Debug, Eq, PartialEq)]
enum NameStep {
    Keep,
    Adopt(String),
    Publish(String),
}

/// A name changed on the server since the last sync wins; otherwise a manager's local rename
/// is published. Everyone else's rename stays on their device.
fn name_step(
    local: &str,
    seen: Option<&str>,
    snapshot: &ServerSyncSnapshot,
    manager: bool,
) -> NameStep {
    match snapshot.server_name.as_deref() {
        Some(shared) if shared == local => NameStep::Keep,
        Some(shared) if seen != Some(shared) => NameStep::Adopt(shared.to_owned()),
        None if local == snapshot.installed_name => NameStep::Keep,
        _ if manager => NameStep::Publish(local.to_owned()),
        _ => NameStep::Keep,
    }
}

async fn sync_name(
    paths: &ClientPaths,
    client: &ManagementClient,
    profile: &ServerProfile,
    snapshot: &ServerSyncSnapshot,
) -> Result<(), ServerSyncError> {
    let seen = read_state(paths)?
        .servers
        .remove(&profile.id)
        .and_then(|server| server.name);
    let name = match name_step(&profile.name, seen.as_deref(), snapshot, manages(profile)) {
        NameStep::Keep => snapshot.server_name.clone(),
        NameStep::Adopt(name) => {
            if validate_server_name(&name).is_err() {
                return Err(ManagementError::ProtocolMismatch.into());
            }
            let adopted = paths.profile_store().update(profile.id, |current| {
                // Renamed here in the meantime: the next sync decides again.
                let unchanged = current.name == profile.name;
                if unchanged {
                    current.name.clone_from(&name);
                }
                Ok(unchanged)
            })?;
            if !adopted {
                return Ok(());
            }
            Some(name)
        }
        NameStep::Publish(name) => {
            let request = ServerNameRequest { name: name.clone() };
            match client.set_server_name(&request).await {
                Ok(()) => Some(name),
                // The VPS is stricter about names; this one stays on this device.
                Err(ManagementError::RequestRejected { .. }) => return Ok(()),
                Err(error) => return Err(error.into()),
            }
        }
    };
    if name == seen {
        return Ok(());
    }
    change_state(paths, |state| {
        state.servers.entry(profile.id).or_default().name = name;
    })
}

/// Saved here before it is removed there, so an interruption repeats instead of losing it.
async fn receive(
    paths: &ClientPaths,
    client: &ManagementClient,
    private_key: &str,
    snapshot: &ServerSyncSnapshot,
    profiles: &[ServerProfile],
) -> Result<(), ServerSyncError> {
    for share in &snapshot.shares {
        let incoming = read_incoming(private_key, share, snapshot)
            .filter(|item| profiles.iter().all(|profile| profile.id != item.server_id));
        if let Some(incoming) = incoming {
            let saved = change_state(paths, |state| {
                // A newer share of the same server from the same device replaces the older one.
                state.incoming.retain(|item| {
                    item.id != incoming.id
                        && (item.server_id != incoming.server_id || item.sender != incoming.sender)
                });
                let room = state.incoming.len() < MAX_INCOMING;
                if room {
                    state.incoming.push(incoming);
                }
                room
            })?;
            if !saved {
                return Ok(());
            }
        }
        client.delete_server_share(share.id).await?;
    }
    Ok(())
}

/// `None` for anything that cannot be opened or used any more.
fn read_incoming(
    private_key: &str,
    share: &ServerShare,
    snapshot: &ServerSyncSnapshot,
) -> Option<Incoming> {
    let opened = open(private_key, &share.sealed).ok()?;
    let invitation = DecodedInvitation::decode(&opened.payload.code).ok()?;
    Some(Incoming {
        id: share.id,
        server_id: invitation.server_id(),
        sender_name: others(snapshot)
            .find(|device| device.sync_key == opened.sender)
            .map(|device| device.name.clone())
            .unwrap_or_default(),
        sender: opened.sender,
        sealed: share.sealed.clone(),
        expires_at_unix: invitation.expires_at_unix(),
    })
}

/// Creates single-use access to this server for each approved device that is not on it.
async fn prepare(
    paths: &ClientPaths,
    client: &ManagementClient,
    private_key: &str,
    profile: &ServerProfile,
    snapshot: &ServerSyncSnapshot,
) -> Result<(), ServerSyncError> {
    let state = read_state(paths)?;
    let wanted: Vec<_> = known_devices(&state)
        .into_iter()
        .filter(|device| {
            state.trusted.contains(&device.key)
                && !others(snapshot).any(|other| other.sync_key == device.key)
                && !state
                    .outgoing
                    .iter()
                    .any(|item| item.server_id == profile.id && item.recipient == device.key)
        })
        .collect();
    if wanted.is_empty() {
        return Ok(());
    }
    let member = client
        .membership()
        .await?
        .members
        .into_iter()
        .find(|member| {
            member
                .devices
                .iter()
                .any(|device| device.id == snapshot.own_device_id)
        })
        .ok_or(ManagementError::ProtocolMismatch)?;
    let name = snapshot.server_name.as_ref().unwrap_or(&profile.name);
    for device in wanted {
        let draft = InvitationDraft::new_for_target(
            profile,
            &member.name,
            &device.name,
            MAX_SERVER_SHARE_SECONDS as u32,
            InvitationTarget {
                member_id: Some(member.id),
                role: Some(member.role),
                administrator: member.administrator,
            },
        )?;
        let response = client.create_invitation_body(&draft.body()).await?;
        let code = draft.finish(response)?;
        let sealed = seal(
            private_key,
            &device.key,
            &SharePayload {
                name: name.clone(),
                code: code.qr_payload().to_owned(),
            },
        )?;
        change_state(paths, |state| {
            state.outgoing.push(Outgoing {
                server_id: profile.id,
                recipient: device.key,
                sealed: Some(sealed),
                expires_at_unix: code.expires_at_unix(),
            });
        })?;
    }
    Ok(())
}

/// Leaves waiting access to other servers for the approved devices that use this one.
async fn deliver(
    paths: &ClientPaths,
    client: &ManagementClient,
    server_id: ServerId,
    snapshot: &ServerSyncSnapshot,
) -> Result<(), ServerSyncError> {
    let state = read_state(paths)?;
    for item in state
        .outgoing
        .iter()
        .filter(|item| item.server_id != server_id && state.trusted.contains(&item.recipient))
    {
        let Some(sealed) = &item.sealed else { continue };
        let Some(device) = others(snapshot).find(|device| device.sync_key == item.recipient) else {
            continue;
        };
        client
            .share_server(&ServerShareRequest {
                recipient: device.device_id,
                sealed: sealed.clone(),
                expires_at_unix: item.expires_at_unix,
            })
            .await?;
        change_state(paths, |state| {
            for sent in &mut state.outgoing {
                if sent.server_id == item.server_id && sent.recipient == item.recipient {
                    sent.sealed = None;
                }
            }
        })?;
    }
    Ok(())
}

/// Each other device once, whichever servers it was seen on.
fn known_devices(state: &SyncState) -> Vec<KnownDevice> {
    let mut devices: Vec<KnownDevice> = Vec::new();
    for device in state.servers.values().flat_map(|server| &server.devices) {
        if !devices.iter().any(|known| known.key == device.key) {
            devices.push(device.clone());
        }
    }
    devices.sort_by(|a, b| (&a.name, &a.key).cmp(&(&b.name, &b.key)));
    devices
}

pub fn server_sync_overview(paths: &ClientPaths) -> Result<ServerSyncOverview, ServerSyncError> {
    overview_with(paths, &paths.secret_store())
}

fn overview_with(
    paths: &ClientPaths,
    store: &dyn SecretStore,
) -> Result<ServerSyncOverview, ServerSyncError> {
    let state = read_state(paths)?;
    let profiles = paths.profile_store().load()?;
    let private_key = own_key(store, false)?;
    let devices = known_devices(&state)
        .into_iter()
        .filter_map(|device| {
            let trusted = state.trusted.contains(&device.key);
            let missing: Vec<_> = profiles
                .iter()
                .filter(|profile| manages(profile))
                .filter_map(|profile| {
                    let state = pending_state(&state, profile.id, &device.key)?;
                    Some(PendingServer {
                        server_id: profile.id,
                        state,
                    })
                })
                .collect();
            (trusted || !missing.is_empty()).then(|| SyncDevice {
                code: key_code(&device.key),
                key: device.key,
                name: device.name,
                trusted,
                missing,
            })
        })
        .collect();
    let incoming = private_key
        .as_ref()
        .map(|private_key| {
            state
                .incoming
                .iter()
                // Added another way since it arrived.
                .filter(|item| profiles.iter().all(|profile| profile.id != item.server_id))
                .filter_map(|item| {
                    let payload = open(private_key, &item.sealed).ok()?.payload;
                    let invitation = DecodedInvitation::decode(&payload.code).ok()?;
                    let name = if validate_server_name(&payload.name).is_ok() {
                        payload.name.clone()
                    } else {
                        invitation.server_name().to_owned()
                    };
                    Some(SharedServer {
                        id: item.id,
                        name,
                        host: invitation.enrollment_binding().endpoint.host,
                        sender_name: item.sender_name.clone(),
                        sender_code: (!state.trusted.contains(&item.sender))
                            .then(|| key_code(&item.sender)),
                        expires_at_unix: item.expires_at_unix,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(ServerSyncOverview {
        code: private_key
            .map(|key| public_key(&key).map(|key| key_code(&key)))
            .transpose()?,
        devices,
        incoming,
        unsupported: profiles
            .iter()
            .map(|profile| profile.id)
            .filter(|id| {
                state
                    .servers
                    .get(id)
                    .is_some_and(|server| !server.supported)
            })
            .collect(),
        failed: false,
    })
}

/// `None` when the device is already on that server, or its VPS has no server sync.
fn pending_state(state: &SyncState, server_id: ServerId, key: &str) -> Option<PendingState> {
    let server = state.servers.get(&server_id);
    if server.is_some_and(|server| server.devices.iter().any(|device| device.key == key)) {
        return None;
    }
    let outgoing = state
        .outgoing
        .iter()
        .find(|item| item.server_id == server_id && item.recipient == key);
    Some(match outgoing {
        Some(item) if item.sealed.is_none() => PendingState::Sent,
        Some(_) => PendingState::Deliver,
        None if server.is_some_and(|server| !server.supported) => return None,
        None => PendingState::Prepare,
    })
}

/// Only for a device a server listed; the person has compared its code before approving.
pub fn set_sync_device_trust(
    paths: &ClientPaths,
    key: &str,
    trusted: bool,
) -> Result<(), ServerSyncError> {
    change_state(paths, |state| {
        if trusted && !known_devices(state).iter().any(|device| device.key == key) {
            return Err(ServerSyncError::NotFound);
        }
        state.trusted.retain(|item| item != key);
        if trusted {
            state.trusted.push(key.to_owned());
        } else {
            state.outgoing.retain(|item| item.recipient != key);
        }
        Ok(())
    })?
}

/// The join code of a received server, for the usual review and join steps.
pub fn shared_server_code(
    paths: &ClientPaths,
    id: ServerShareId,
) -> Result<Zeroizing<String>, ServerSyncError> {
    code_with(paths, &paths.secret_store(), id)
}

fn code_with(
    paths: &ClientPaths,
    store: &dyn SecretStore,
    id: ServerShareId,
) -> Result<Zeroizing<String>, ServerSyncError> {
    let private_key = own_key(store, false)?.ok_or(ServerSyncError::NotFound)?;
    let state = read_state(paths)?;
    let item = state
        .incoming
        .iter()
        .find(|item| item.id == id)
        .ok_or(ServerSyncError::NotFound)?;
    Ok(Zeroizing::new(
        open(&private_key, &item.sealed)?.payload.code.clone(),
    ))
}

pub fn dismiss_shared_server(
    paths: &ClientPaths,
    id: ServerShareId,
) -> Result<(), ServerSyncError> {
    change_state(paths, |state| state.incoming.retain(|item| item.id != id))
}
