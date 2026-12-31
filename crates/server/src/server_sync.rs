//! The shared server name and the sealed mailbox between one person's devices. Like the
//! device platforms, it lives in its own file beside the authorization document: nothing here
//! grants access, so nothing runs an authorization commit. Losing the file only loses the
//! shared name and undelivered shares; the apps publish their keys again. The authorization
//! lock serializes the writes.

use super::*;
use sirinvpn_protocol::{
    MAX_SEALED_SHARE_BYTES, MAX_SERVER_SHARE_SECONDS, ServerNameRequest, ServerShare,
    ServerShareId, ServerShareRequest, ServerSyncDevice, ServerSyncKeyRequest, ServerSyncSnapshot,
};

const FILE_NAME: &str = "server-sync.json";
const MAX_FILE_BYTES: usize = 4 * 1024 * 1024;
/// One person's undelivered shares, so nobody can fill the mailbox for the others.
const MAX_SHARES_PER_PERSON: usize = 16;
const MAX_SHARES: usize = 128;

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
struct SyncState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server_name: Option<String>,
    #[serde(default)]
    keys: HashMap<DeviceId, String>,
    #[serde(default)]
    shares: Vec<StoredShare>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct StoredShare {
    recipient: DeviceId,
    #[serde(flatten)]
    share: ServerShare,
}

fn path(state: &AppState) -> PathBuf {
    state.paths.authorization.with_file_name(FILE_NAME)
}

/// Only current devices and live shares; a missing or unreadable file reads as empty.
fn load(state: &AppState, current: &AuthorizationDocument) -> SyncState {
    let mut stored: SyncState =
        sirinvpn_platform::files::read_bounded(&path(state), MAX_FILE_BYTES)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
    let now = unix_time();
    let exists = |id: DeviceId| current.devices.iter().any(|device| device.id == id);
    stored.keys.retain(|id, _| exists(*id));
    stored
        .shares
        .retain(|item| item.share.expires_at_unix > now && exists(item.recipient));
    stored
}

fn save(state: &AppState, stored: &SyncState) -> Result<(), ApiError> {
    serde_json::to_vec(stored)
        .map_err(anyhow::Error::from)
        .and_then(|bytes| {
            sirinvpn_platform::files::atomic_write(&path(state), &bytes, true)?;
            Ok(())
        })
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                ErrorCode::InstallationFailed,
                "the server sync state could not be saved",
            )
        })
}

fn caller_device<'a>(
    current: &'a AuthorizationDocument,
    caller: &CallerIdentity,
    manager_required: bool,
) -> Result<&'a DeviceRecord, ApiError> {
    authorize_current(current, caller, manager_required)?;
    current
        .device_for_fingerprint(&caller.certificate_fingerprint)
        .ok_or_else(ApiError::forbidden)
}

pub(super) async fn snapshot_handler(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerIdentity>,
) -> Result<Json<ApiEnvelope<ServerSyncSnapshot>>, ApiError> {
    let authorization = require_authorization(&state)?;
    let current = authorization.read().await;
    let own = caller_device(&current, &caller, false)?;
    let stored = load(&state, &current);
    let devices = current
        .devices
        .iter()
        .filter(|device| device.member_id == own.member_id)
        .filter_map(|device| {
            Some(ServerSyncDevice {
                device_id: device.id,
                name: device.name.clone(),
                sync_key: stored.keys.get(&device.id)?.clone(),
            })
        })
        .collect();
    Ok(Json(ApiEnvelope::new(ServerSyncSnapshot {
        server_name: stored.server_name,
        installed_name: state.configuration.server_name.clone(),
        own_device_id: own.id,
        devices,
        shares: stored
            .shares
            .into_iter()
            .filter(|item| item.recipient == own.id)
            .map(|item| item.share)
            .collect(),
    })))
}

/// The request cannot name another device. A new key drops shares sealed to the old one.
pub(super) async fn key_handler(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerIdentity>,
    Json(request): Json<ServerSyncKeyRequest>,
) -> Result<Json<ApiEnvelope<()>>, ApiError> {
    if decode_key(&request.sync_key).is_err() {
        return Err(ApiError::invalid("the sync key is invalid"));
    }
    let authorization = require_authorization(&state)?;
    let current = authorization.write().await;
    let own = caller_device(&current, &caller, false)?.id;
    let mut stored = load(&state, &current);
    if stored.keys.get(&own) == Some(&request.sync_key) {
        return Ok(Json(ApiEnvelope::new(())));
    }
    limit_mutation(&state, &current, &caller)?;
    stored.keys.insert(own, request.sync_key);
    stored.shares.retain(|item| item.recipient != own);
    save(&state, &stored)?;
    Ok(Json(ApiEnvelope::new(())))
}

pub(super) async fn name_handler(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerIdentity>,
    Json(request): Json<ServerNameRequest>,
) -> Result<Json<ApiEnvelope<()>>, ApiError> {
    let name = validate_new_display_name(&request.name)
        .map_err(|error| ApiError::invalid(error.to_string()))?;
    let authorization = require_authorization(&state)?;
    let current = authorization.write().await;
    caller_device(&current, &caller, true)?;
    let mut stored = load(&state, &current);
    if stored.server_name.as_ref() != Some(&name) {
        stored.server_name = Some(name);
        save(&state, &stored)?;
    }
    Ok(Json(ApiEnvelope::new(())))
}

pub(super) async fn share_handler(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerIdentity>,
    Json(request): Json<ServerShareRequest>,
) -> Result<Json<ApiEnvelope<()>>, ApiError> {
    let now = unix_time();
    if request.sealed.is_empty()
        || request.sealed.len() > MAX_SEALED_SHARE_BYTES
        || STANDARD.decode(&request.sealed).is_err()
        || request.expires_at_unix <= now
        // The issuing VPS's clock set the expiry; allow it a small lead over this one.
        || request.expires_at_unix > now + MAX_SERVER_SHARE_SECONDS + 60 * 60
    {
        return Err(ApiError::invalid("the server share is invalid"));
    }
    let authorization = require_authorization(&state)?;
    let current = authorization.write().await;
    let own = caller_device(&current, &caller, false)?;
    let mut stored = load(&state, &current);
    let person: HashSet<_> = current
        .devices
        .iter()
        .filter(|device| device.member_id == own.member_id)
        .map(|device| device.id)
        .collect();
    // Another person's device, an unknown one and one without a key get the same answer.
    if request.recipient == own.id
        || !person.contains(&request.recipient)
        || !stored.keys.contains_key(&request.recipient)
    {
        return Err(ApiError::forbidden());
    }
    limit_mutation(&state, &current, &caller)?;
    let waiting = stored
        .shares
        .iter()
        .filter(|item| person.contains(&item.recipient))
        .count();
    if waiting >= MAX_SHARES_PER_PERSON || stored.shares.len() >= MAX_SHARES {
        return Err(ApiError::conflict("too many server shares are waiting"));
    }
    stored.shares.push(StoredShare {
        recipient: request.recipient,
        share: ServerShare {
            id: ServerShareId::new(),
            sealed: request.sealed,
            expires_at_unix: request.expires_at_unix,
        },
    });
    save(&state, &stored)?;
    Ok(Json(ApiEnvelope::new(())))
}

/// Only the recipient removes a share, once it has saved it; repeats succeed.
pub(super) async fn delete_share_handler(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerIdentity>,
    AxumPath(share_id): AxumPath<String>,
) -> Result<Json<ApiEnvelope<()>>, ApiError> {
    let share_id = share_id
        .parse::<ServerShareId>()
        .map_err(|_| ApiError::invalid("the server share identifier is invalid"))?;
    let authorization = require_authorization(&state)?;
    let current = authorization.write().await;
    let own = caller_device(&current, &caller, false)?.id;
    let mut stored = load(&state, &current);
    let before = stored.shares.len();
    stored
        .shares
        .retain(|item| item.recipient != own || item.share.id != share_id);
    if stored.shares.len() != before {
        save(&state, &stored)?;
    }
    Ok(Json(ApiEnvelope::new(())))
}
