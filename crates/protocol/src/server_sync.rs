//! Server sync: the shared server name, and the sealed mailbox one person's devices use to
//! hand each other access to further servers. The VPS stores it and cannot read a share.

use crate::{DeviceId, ServerShareId};
use serde::{Deserialize, Serialize};

/// A sealed share carries one single-use join code, well under this.
pub const MAX_SEALED_SHARE_BYTES: usize = 16 * 1024;
/// The longest a join code, and so a share, can live.
pub const MAX_SERVER_SHARE_SECONDS: u64 = 7 * 24 * 60 * 60;

/// `GET /v1/server-sync`: only the calling person's own devices, and only the caller's shares.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServerSyncSnapshot {
    /// The name every device shows; absent until a manager renames the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    /// The name given at installation.
    pub installed_name: String,
    pub own_device_id: DeviceId,
    pub devices: Vec<ServerSyncDevice>,
    pub shares: Vec<ServerShare>,
}

/// A device that published its sync key; the key also identifies it across servers.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServerSyncDevice {
    pub device_id: DeviceId,
    pub name: String,
    pub sync_key: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServerShare {
    pub id: ServerShareId,
    pub sealed: String,
    pub expires_at_unix: u64,
}

/// `PUT /v1/server-sync/key`: the calling device's own X25519 public key.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSyncKeyRequest {
    pub sync_key: String,
}

/// `PUT /v1/server-sync/name`: Owner and Admins only.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerNameRequest {
    pub name: String,
}

/// `POST /v1/server-sync/shares`: for another device of the same person.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerShareRequest {
    pub recipient: DeviceId,
    pub sealed: String,
    pub expires_at_unix: u64,
}
