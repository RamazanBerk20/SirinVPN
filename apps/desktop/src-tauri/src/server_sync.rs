//! Server sync between this person's devices; the rules live in `sirinvpn_core`.

use super::*;
use sirinvpn_core::ServerSyncOverview;
use sirinvpn_protocol::ServerShareId;

async fn blocking<T: Send + 'static>(
    state: &State<'_, AppState>,
    task: impl FnOnce(&ClientPaths) -> Result<T, sirinvpn_core::ServerSyncError> + Send + 'static,
) -> Result<T, String> {
    let paths = state.paths.clone();
    tauri::async_runtime::spawn_blocking(move || task(&paths).map_err(safe_error))
        .await
        .map_err(|_| "Server sync was interrupted. Try again.".to_owned())?
}

/// Exchanges with the connected server first when one is named.
#[tauri::command]
pub(super) async fn sync_servers(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    server_id: Option<String>,
) -> Result<ServerSyncOverview, String> {
    let mut failed = false;
    if let Some(server_id) = server_id {
        let session = crate::management_session::connected_read(&app, &server_id).await?;
        failed = sirinvpn_core::sync_servers(&state.paths, &session, session.profile.id)
            .await
            .is_err();
    }
    let mut overview = blocking(&state, sirinvpn_core::server_sync_overview).await?;
    overview.failed = failed;
    Ok(overview)
}

#[tauri::command]
pub(super) async fn trust_sync_device(
    state: State<'_, AppState>,
    key: String,
    trusted: bool,
) -> Result<(), String> {
    blocking(&state, move |paths| {
        sirinvpn_core::set_sync_device_trust(paths, &key, trusted)
    })
    .await
}

#[tauri::command]
pub(super) async fn shared_server_code(
    state: State<'_, AppState>,
    id: ServerShareId,
) -> Result<serde_json::Value, String> {
    blocking(&state, move |paths| {
        sirinvpn_core::shared_server_code(paths, id)
            .map(|code| serde_json::json!({ "code": code.as_str() }))
    })
    .await
}

#[tauri::command]
pub(super) async fn dismiss_shared_server(
    state: State<'_, AppState>,
    id: ServerShareId,
) -> Result<(), String> {
    blocking(&state, move |paths| {
        sirinvpn_core::dismiss_shared_server(paths, id)
    })
    .await
}
