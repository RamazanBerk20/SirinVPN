
mod app_notifications;
mod app_preferences;
mod connection_preferences;
mod diagnostics;
mod invitation_preview;
mod management_session;
mod management_types;
use app_preferences::{get_app_preferences, set_app_preferences};
use app_preferences::{request_notification_permission, test_notification};
use connection_preferences::{get_connection_preferences, set_connection_preferences};
use management_types::*;
mod connection_controller;
mod connection_notifications;
mod desktop_lifecycle;
#[cfg_attr(windows, path = "desktop_startup_windows.rs")]
mod desktop_startup;
mod desktop_tray;
mod local_component;
mod native_text;
mod wifi_automation;

mod command_error;
use command_error::{CommandError, command_error};
mod command_types;
use command_types::*;
mod hetzner;
mod provisioning;
mod server_preflight;
mod ssh_login;
mod ssh_trust;
mod vps_baseline;
mod vps_release;
mod vps_transaction;
use provisioning::*;
mod backups;
mod credential_storage;
use backups::*;
mod vps_backup_schedule;
mod endpoints;
use endpoints::*;
mod connection;
mod connection_policy;
mod server_status_stream;
use connection::*;
mod local_status_stream;
mod management;
use management::*;
mod wireguard_device;
use wireguard_device::*;
mod member_lifecycle;
use member_lifecycle::*;
mod recovery;
use recovery::*;
mod server_sync;
mod identity;
use identity::*;
mod application_routing;
mod picked_files;
#[cfg(test)]
mod command_acl;
#[cfg_attr(windows, path = "helper_windows.rs")]
mod helper;
use helper::*;

#[cfg_attr(windows, path = "release_update_windows.rs")]
mod release_update;
mod release_update_status;

use anyhow::Result;
use anyhow::{anyhow, bail};
use qrcode::{EcLevel, QrCode, render::svg};
use release_update::{
    check_release_update, discard_release_update, get_release_update_status,
    install_release_update, rollback_release_update,
};
use serde::{Deserialize, Serialize};
use sirinvpn_core::{
    ClientPaths, EndpointTransitionCode, KeyRotationResult, NetworkContext,
    RotationConnectionPolicy, SecretIdentity, SecretStore, apply_endpoint_transition,
    create_endpoint_transition, has_pending_key_rotation, publish_endpoint_transition,
    rotate_current_device_keys_with_policy,
};
use sirinvpn_core::{
    DecodedInvitation, InvitationDraft, InvitationTarget, ManagementClient, ManagementError,
};
use sirinvpn_installer::{
    InstallRequest, Provisioner, SshAuthentication, SshTarget, UninstallRequest,
};
use sirinvpn_installer::{
    RepairRequest, ServerBackupOutcome, ServerBackupRequest, new_identity_for_server,
    parse_nat64_prefix,
};
use sirinvpn_protocol::{
    ConnectionState, NetworkProfile, PrivateDnsRecord, ServerEndpoint, ServerId, ServerProfile,
    ServerStatus, ipv6_tunnel_address, validate_dns_upstream, validate_private_dns_records,
};
use sirinvpn_protocol::{
    CurrentConfiguration, DeviceId, DevicePair, DiagnosticReport, InvitationId, MemberId,
    MembershipSnapshot, PortForwardCreateRequest,
};
use sirinvpn_protocol::{DnsUpstream, ServerRole, TransportKind, TransportPreference};
use sirinvpn_transport::{AutomaticAttempt, establish_automatic};
use sirinvpn_transport::{TransportEngine, TransportSelection};
use sirinvpn_tunnel_model::{
    LocalTunnelStatus, TunnelConnectRequest, TunnelRoutingMode, TunnelRoutingPolicy,
    automatic_reconnect_candidates,
};
use std::path::Path;
use std::{env, net::IpAddr, path::PathBuf};
use tauri::State;
use zeroize::{Zeroize, Zeroizing};

struct AppState {
    paths: ClientPaths,
    speed_test: sirinvpn_core::diagnostics::SpeedTestSlot,
}

#[tauri::command]
fn client_platform() -> &'static str {
    "desktop"
}

/// The one page the app can open outside itself; the webview supplies no address.
const SPONSOR_URL: &str = "https://github.com/sponsors/RamazanBerk20";

#[tauri::command]
fn open_sponsor_page() -> Result<(), String> {
    let mut command = if cfg!(target_os = "windows") {
        std::process::Command::new("explorer.exe")
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open")
    } else {
        std::process::Command::new("xdg-open")
    };
    // The opener's exit status says nothing reliable (explorer.exe returns 1 on success).
    command
        .arg(SPONSOR_URL)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|_| "The browser couldn’t be opened.".to_owned())
}

fn safe_error(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn run_inner() -> tauri::Result<()> {
    let paths = match ClientPaths::discover() {
        Ok(paths) => paths,
        Err(_) => std::process::exit(1),
    };
    let mut context = tauri::generate_context!();
    // Decide initial visibility from persisted preferences before showing the window.
    if let Some(window) = context
        .config_mut()
        .app
        .windows
        .iter_mut()
        .find(|window| window.label == "main")
    {
        window.visible = false;
        window.decorations = false;
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, args, _| {
            if !args.iter().any(|arg| arg == "--autostart") {
                desktop_lifecycle::show_main(app);
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .setup(desktop_lifecycle::setup)
        .on_page_load(|webview, payload| {
            // Reloads skip React cleanup; drop the previous document's status channels.
            if webview.label() == "main"
                && payload.event() == tauri::webview::PageLoadEvent::Started
            {
                use tauri::Manager;
                local_status_stream::clear();
                webview
                    .state::<server_status_stream::StatusSubscriptions>()
                    .abort_all();
            }
        })
        .manage(connection_notifications::ConnectionNotifications::default())
        .manage(AppState {
            paths,
            speed_test: Default::default(),
        })
        .manage(server_status_stream::StatusSubscriptions::default())
        .manage(release_update::ReleaseUpdateRuntime::default())
        .manage(vps_baseline::BaselineRuntime::default())
        .invoke_handler(tauri::generate_handler![
            credential_storage::credential_storage,
            application_routing::launch_vpn_application,
            picked_files::pick_path,
            local_status_stream::subscribe_local_status,
            local_status_stream::unsubscribe_local_status,
            local_component::local_component_update_status,
            local_component::install_local_vpn_component,
            client_platform,
            open_sponsor_page,
            invitation_preview::preview_invitation,
            get_app_preferences,
            get_connection_preferences,
            set_connection_preferences,
            set_app_preferences,
            request_notification_permission,
            test_notification,
            get_release_update_status,
            rollback_release_update,
            check_release_update,
            install_release_update,
            discard_release_update,
            // Windows closes the app to run its installer, which leaves nothing to restart.
            #[cfg(not(windows))]
            release_update::restart_app,
            list_servers,
            update_server_presentation,
            server_sync::sync_servers,
            server_sync::trust_sync_device,
            server_sync::shared_server_code,
            server_sync::dismiss_shared_server,
            probe_host_key,
            ssh_trust::inspect_ssh_host,
            ssh_trust::trust_ssh_host,
            ssh_login::get_ssh_login,
            ssh_login::save_ssh_login,
            ssh_login::forget_ssh_login,
            provision_server,
            hetzner::hetzner_catalog,
            hetzner::create_hetzner_server,
            hetzner::wait_hetzner_server,
            hetzner::cancel_hetzner_wait,
            hetzner::delete_hetzner_server,
            hetzner::find_hetzner_server,
            vps_transaction::install_transaction_status,
            vps_transaction::resolve_install_transaction,
            vps_transaction::abandon_install_transaction,
            vps_transaction::plan_server_operation,
            server_preflight::inspect_server_network,
            vps_release::manage_vps_release,
            vps_baseline::prepare_vps_baseline,
            vps_baseline::install_vps_baseline,
            vps_baseline::discard_vps_baseline,
            remove_server,
            export_server_backup,
            import_server_backup,
            export_vps_backup,
            restore_vps_backup,
            vps_backup_schedule::vps_backup_schedules,
            vps_backup_schedule::set_vps_backup_schedule,
            vps_backup_schedule::disable_vps_backup_schedule,
            vps_backup_schedule::run_scheduled_vps_backup,
            uninstall_server,
            repair_server,
            create_endpoint_update,
            available_endpoint_update,
            apply_endpoint_update,
            publish_endpoint_update,
            connect_server,
            wifi_automation::get_wifi_policy,
            wifi_automation::set_wifi_policy,
            wifi_automation::trust_current_wifi,
            wifi_automation::forget_trusted_wifi,
            connection_policy::connect_server_with_policy,
            connection_policy::resume_server,
            connection_controller::reconnect_server,
            desktop_tray::navigation::desktop_navigation,
            desktop_tray::navigation::desktop_navigation_ack,
            desktop_tray::navigation::desktop_selection,
            native_text::set_native_text,
            current_network_profile,
            disconnect_server,
            local_status,
            server_status,
            server_status_stream::subscribe_server_status,
            server_status_stream::unsubscribe_server_status,
            server_configuration,
            run_diagnostics,
            run_speed_test,
            cancel_speed_test,
            membership,
            create_invitation,
            create_wireguard_device,
            cancel_invitation,
            rename_device,
            revoke_device,
            update_device_peer_communication,
            update_device_subnet_routes,
            set_device_pair,
            remove_device_pair,
            dns_blocklist_settings,
            update_dns_blocklist,
            alert_settings,
            update_alerts,
            send_test_alert,
            create_port_forward,
            remove_port_forward,
            update_member_access,
            update_member_suspension,
            update_member_policy,
            rename_member,
            recovery_settings,
            update_recovery_policy,
            create_recovery_key,
            revoke_recovery_key,
            preview_recovery_key,
            recover_owner_access,
            export_recovery_package,
            import_recovery_package,
            revoke_member_devices,
            transfer_ownership,
            key_rotation_pending,
            preshared_key_rotation_recommended,
            rotate_device_keys,
            join_server,
        ])
        .run(context)
}

pub fn run() {
    if run_inner().is_err() {
        std::process::exit(1);
    }
}
