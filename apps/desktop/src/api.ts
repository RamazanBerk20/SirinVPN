import type { CreatedHetznerServer, HetznerCatalog, HetznerReady, HetznerServer, SavedSshLogin, SshLoginInput, WifiPolicySnapshot } from "./types";
import type { VpsReleaseInput, VpsBaselineAccess, VpsBaselineCandidate } from "./features/settings/vpsRelease";
import { Channel } from "@tauri-apps/api/core";
import { invoke, isAndroid, isDemo, watchAndroidStatus, watchAndroidServerStatus } from "./platform";
import type { ConnectionPreferences } from "./features/connection/connectionPreferences";
import type {
  AppPreferences,
  NotificationPermission,
  PreferencesSnapshot,
} from "./features/settings/preferences";
import type {
  ClientPlatform,
  CurrentConfiguration,
  DiagnosticReport,
  EndpointTransitionResult,
  EndpointUpdateCodeResult,
  InvitationResult,
  KeyRotationResult,
  LocalTunnelStatus,
  SshHostInspection,
  MembershipSnapshot,
  NetworkProfile,
  PortForwardProtocol,
  ProvisionInput,
  ProvisionResult,
  NetworkPreflight,
  TransportSetup,
  RepairInput,
  RepairResult,
  ReleaseUpdateCandidate,
  ReleaseUpdateStatus,
  ReleaseUpdateChannel,
  ServerBackupResult,
  ServerProfile,
  ServerRestoreResult,
  ServerSyncOverview,
  ServerStatus,
  ServerStatusEvent,
  TransportPreference,
  TunnelRoutingPolicy,
  UninstallInput,
  VpsBackupInput,
  VpsRestoreInput,
  VpsBackupSchedule,
  VpsBackupScheduleInput,
} from "./types";

/** A status channel; the demo answers with a plain object, since a Tauri `Channel` needs the native bridge. */
function channel<T>(onmessage: (event: T) => void): Channel<T> | { onmessage: (event: T) => void } {
  if (isDemo) return { onmessage };
  const native = new Channel<T>();
  native.onmessage = onmessage;
  return native;
}

export const api = {
  watchLocalStatus: (onEvent: (event: import("./types").LocalStatusEvent) => void): (() => void) => {
    // The native Android watch is off in the demo, which uses the routed subscription.
    if (isAndroid && !isDemo) return watchAndroidStatus(onEvent);
    const subscriptionId = crypto.randomUUID();
    let active = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const start = (): Promise<void> => {
      const onMessage = channel<import("./types").LocalStatusEvent>(event => { if (active) onEvent(event); });
      return invoke<void>("subscribe_local_status", { subscriptionId, onEvent: onMessage }).catch(() => {
        if (!active) return;
        onEvent({ status: null, sequence: 0, generation: 0, phase: "unknown", stale: true });
        timer = setTimeout(() => { ready = start(); }, 1_000);
      });
    };
    let ready = start();
    return () => {
      active = false; clearTimeout(timer);
      void ready.then(() => invoke<void>("unsubscribe_local_status", { subscriptionId })).catch(() => {});
    };
  },
  localComponentUpdateStatus: () => invoke<{ install_available: boolean; update_required: boolean }>("local_component_update_status"),
  installLocalVpnComponent: () => invoke<LocalTunnelStatus>("install_local_vpn_component", { confirmed: true }),
  launchVpnApplication: (serverId: string, executable: string, args: string[]) =>
    invoke<{ process_id: number | null; completed: boolean }>("launch_vpn_application", { serverId, executable, arguments: args }),
  prepareVpsBaseline: (input: VpsBaselineAccess & { source: string; channel: "stable" | "preview" }) => invoke<VpsBaselineCandidate>("prepare_vps_baseline", { input }),
  installVpsBaseline: (input: VpsBaselineAccess & { manifest_sha256: string }) => invoke<unknown>("install_vps_baseline", { input }),
  discardVpsBaseline: (serverId: string) => invoke<void>("discard_vps_baseline", { serverId }),
  manageVpsRelease: <T>(input: VpsReleaseInput) => invoke<T>("manage_vps_release", { input }),
  inspectServerNetwork: (input: { ssh: SshLoginInput; transport: TransportSetup; endpoint_discovery_port?: number }) =>
    invoke<NetworkPreflight>("inspect_server_network", { input }),
  getWifiPolicy: () => invoke<WifiPolicySnapshot>("get_wifi_policy"),
  setWifiPolicy: (policy: WifiPolicySnapshot["policy"]) => invoke<void>("set_wifi_policy", { policy }),
  trustCurrentWifi: (expectedNetworkToken: string, label: string) => invoke<void>("trust_current_wifi", { expectedNetworkToken, label }),
  forgetTrustedWifi: (id: string) => invoke<void>("forget_trusted_wifi", { id }),
  getConnectionPreferences: (serverId: string) =>
    invoke<ConnectionPreferences>("get_connection_preferences", { serverId }),
  setConnectionPreferences: (
    serverId: string,
    preferences: ConnectionPreferences,
  ) =>
    invoke<ConnectionPreferences>("set_connection_preferences", {
      serverId,
      preferences,
    }),
  getAppPreferences: () => invoke<PreferencesSnapshot>("get_app_preferences"),
  setAppPreferences: (preferences: AppPreferences) =>
    invoke<PreferencesSnapshot>("set_app_preferences", { preferences }),
  requestNotificationPermission: () =>
    invoke<NotificationPermission>("request_notification_permission"),
  testNotification: () => invoke<void>("test_notification"),
  clientPlatform: () => invoke<ClientPlatform>("client_platform"),
  /** Opens the project's fixed GitHub Sponsors page in the default browser; the address lives in native code. */
  openSponsorPage: () => invoke<void>("open_sponsor_page"),
  checkReleaseUpdate: (source: string, channel: ReleaseUpdateChannel) =>
    invoke<ReleaseUpdateCandidate>("check_release_update", {
      input: { source, channel },
    }),
  installReleaseUpdate: (confirmed: boolean, baselineOnly = false) =>
    invoke<ReleaseUpdateCandidate>("install_release_update", {
      input: { confirmed, ...(isAndroid ? { baseline_only: baselineOnly } : {}) },
    }),
  discardReleaseUpdate: () => invoke<void>("discard_release_update"),
  /** Desktop only, after installing an update; the app exits once this returns. */
  restartApp: () => invoke<void>("restart_app"),
  releaseUpdateStatus: () => invoke<ReleaseUpdateStatus>("get_release_update_status"),
  rollbackReleaseUpdate: (expectedVersion: string) => invoke<void>("rollback_release_update", {
    input: { confirmed: true, expected_version: expectedVersion },
  }),
  updateServerPresentation: (
    serverId: string,
    name: string | null,
    favorite: boolean | null,
  ) => invoke<void>("update_server_presentation", { serverId, name, favorite }),
  listServers: () => invoke<ServerProfile[]>("list_servers"),
  /** Exchanges with the connected server first; null only reads what this device already knows. */
  syncServers: (serverId: string | null) => invoke<ServerSyncOverview>("sync_servers", { serverId }),
  trustSyncDevice: (key: string, trusted: boolean) => invoke<void>("trust_sync_device", { key, trusted }),
  sharedServerCode: (id: string) => invoke<{ code: string }>("shared_server_code", { id }),
  dismissSharedServer: (id: string) => invoke<void>("dismiss_shared_server", { id }),
  probeHostKey: (host: string, port: number) =>
    invoke<string>("probe_host_key", { input: { host, port } }),
  inspectSshHost: (host: string, port: number) =>
    invoke<SshHostInspection>("inspect_ssh_host", { input: { host, port } }),
  trustSshHost: (host: string, port: number, fingerprint: string) =>
    invoke<void>("trust_ssh_host", { input: { host, port }, fingerprint }),
  getSshLogin: (host: string) =>
    invoke<SavedSshLogin | null>("get_ssh_login", { host }),
  saveSshLogin: (input: SshLoginInput) =>
    invoke<SavedSshLogin>("save_ssh_login", { input }),
  forgetSshLogin: (host: string) => invoke<void>("forget_ssh_login", { host }),
  provisionServer: (input: ProvisionInput) =>
    invoke<ProvisionResult>("provision_server", { input }),
  hetznerCatalog: (apiToken: string) =>
    invoke<HetznerCatalog>("hetzner_catalog", { apiToken }),
  createHetznerServer: (apiToken: string, request: { location: string; server_type: string; accepted_monthly_price: string }) =>
    invoke<CreatedHetznerServer>("create_hetzner_server", { apiToken, request }),
  waitHetznerServer: (apiToken: string, server: HetznerServer) =>
    invoke<HetznerReady>("wait_hetzner_server", { apiToken, server }),
  /** After an uncertain create: the server SirinVPN named `name`, with the login key kept for it, or null if Hetzner has none. */
  findHetznerServer: (apiToken: string, name: string) =>
    invoke<CreatedHetznerServer | null>("find_hetzner_server", { apiToken, name }),
  cancelHetznerWait: () => invoke<void>("cancel_hetzner_wait"),
  deleteHetznerServer: (apiToken: string, server: HetznerServer) =>
    invoke<void>("delete_hetzner_server", { apiToken, server }),
  removeServer: (serverId: string) =>
    invoke<void>("remove_server", { serverId }),
  exportServerBackup: (
    serverId: string,
    path: string,
    password: string,
    confirmed: boolean,
  ) =>
    invoke<void>("export_server_backup", {
      input: { server_id: serverId, path, password, confirmed },
    }),
  importServerBackup: (path: string, password: string) =>
    invoke<ServerProfile>("import_server_backup", {
      input: { path, password },
    }),
  exportVpsBackup: (input: VpsBackupInput) =>
    invoke<ServerBackupResult>("export_vps_backup", { input }),
  restoreVpsBackup: (input: VpsRestoreInput) =>
    invoke<ServerRestoreResult>("restore_vps_backup", { input }),
  vpsBackupSchedules: () =>
    invoke<VpsBackupSchedule[]>("vps_backup_schedules"),
  setVpsBackupSchedule: (input: VpsBackupScheduleInput) =>
    invoke<VpsBackupSchedule>("set_vps_backup_schedule", { input }),
  disableVpsBackupSchedule: (serverId: string) =>
    invoke<void>("disable_vps_backup_schedule", { serverId }),
  runScheduledVpsBackup: (serverId: string, interactive: boolean) =>
    invoke<VpsBackupSchedule>("run_scheduled_vps_backup", { serverId, interactive }),
  uninstallServer: (input: UninstallInput) =>
    invoke<void>("uninstall_server", { input }),
  repairServer: (input: RepairInput) =>
    invoke<RepairResult>("repair_server", { input }),
  createEndpointUpdate: (serverId: string) =>
    invoke<EndpointUpdateCodeResult>("create_endpoint_update", { serverId }),
  availableEndpointUpdate: (serverId: string) =>
    invoke<EndpointUpdateCodeResult | null>("available_endpoint_update", {
      serverId,
    }),
  applyEndpointUpdate: (serverId: string, code: string) =>
    invoke<EndpointTransitionResult>("apply_endpoint_update", {
      input: { server_id: serverId, code },
    }),
  publishEndpointUpdate: (serverId: string, code: string) =>
    invoke<EndpointTransitionResult>("publish_endpoint_update", {
      input: { server_id: serverId, code },
    }),
  keyRotationPending: (serverId: string) =>
    invoke<boolean>("key_rotation_pending", { serverId }),
  presharedKeyRotationRecommended: (serverId: string) =>
    invoke<boolean>("preshared_key_rotation_recommended", { serverId }),
  rotateDeviceKeys: (serverId: string, confirmed: boolean) =>
    invoke<KeyRotationResult>("rotate_device_keys", {
      input: { server_id: serverId, confirmed },
    }),
  connect: (
    serverId: string,
    persistentProtection: boolean,
    transport: TransportPreference,
    networkProfile: NetworkProfile,
    routing: TunnelRoutingPolicy,
  ) =>
    invoke<LocalTunnelStatus>("connect_server", {
      serverId,
      persistentProtection,
      transport,
      networkProfile,
      routing,
    }),
  connectWithPolicy: (serverId: string, preferences: ConnectionPreferences) =>
    invoke<LocalTunnelStatus>("connect_server_with_policy", {
      serverId,
      preferences,
    }),
  currentNetworkProfile: () =>
    invoke<NetworkProfile>("current_network_profile"),
  resume: (serverId: string) =>
    invoke<LocalTunnelStatus>("resume_server", { serverId }),
  disconnect: () => invoke<LocalTunnelStatus>("disconnect_server"),
  localStatus: () => invoke<LocalTunnelStatus>("local_status"),
  serverStatus: (serverId: string) =>
    invoke<ServerStatus>("server_status", { serverId }),
  watchServerStatus: (
    serverId: string,
    onEvent: (event: ServerStatusEvent) => void,
  ): (() => void) => {
    if (isAndroid) return watchAndroidServerStatus(serverId, onEvent);
    const subscriptionId = crypto.randomUUID();
    let active = true;
    let retry: ReturnType<typeof setTimeout> | undefined;
    const start = (): Promise<void> => {
      // `stopped` is final: the server was removed, so the native watch ended.
      const onMessage = channel<ServerStatusEvent | { kind: "state"; state: "stopped" }>((event) => {
        if (event.kind === "state" && event.state === "stopped") return;
        if (active) onEvent(event);
      });
      return invoke<void>("subscribe_server_status", {
        serverId,
        subscriptionId,
        onEvent: onMessage,
      }).catch(() => {
        if (!active) return;
        onEvent({ kind: "state", state: "reconnecting" });
        retry = setTimeout(() => {
          ready = start();
        }, 2_000);
      });
    };
    let ready = start();
    return () => {
      active = false;
      clearTimeout(retry);
      // A slow subscription acknowledgement must not arrive after its cancellation.
      void ready
        .then(() =>
          invoke<void>("unsubscribe_server_status", { subscriptionId }),
        )
        .catch(() => {});
    };
  },
  serverConfiguration: (serverId: string) =>
    invoke<CurrentConfiguration>("server_configuration", { serverId }),
  diagnostics: (serverId: string) =>
    invoke<DiagnosticReport>("run_diagnostics", { serverId }),
  /** `null` when the test was cancelled. */
  speedTest: (serverId: string) => invoke<import("./types").SpeedTestResult | null>("run_speed_test", { serverId }),
  cancelSpeedTest: () => invoke<void>("cancel_speed_test"),
  membership: (serverId: string) =>
    invoke<MembershipSnapshot>("membership", { serverId }),
  dnsBlocklistSettings: (serverId: string) => invoke<import("./types").DnsBlocklistSettings>("dns_blocklist_settings", { serverId }),
  updateDnsBlocklist: (serverId: string, policy: import("./types").DnsBlocklistPolicy) => invoke<import("./types").DnsBlocklistSettings>("update_dns_blocklist", { serverId, policy }),
  alertSettings: (serverId: string) => invoke<import("./types").AlertSettings>("alert_settings", { serverId }),
  updateAlerts: (serverId: string, policy: import("./types").AlertPolicy) => invoke<import("./types").AlertSettings>("update_alerts", { serverId, policy }),
  sendTestAlert: (serverId: string) => invoke<import("./types").AlertTestResult>("send_test_alert", { serverId }),
  recoverySettings: (serverId: string) => invoke<import("./types").RecoverySettings>("recovery_settings", { serverId }),
  updateRecoveryPolicy: (serverId: string, administratorMemberIds: string[]) => invoke<import("./types").RecoverySettings>("update_recovery_policy", { serverId, administratorMemberIds }),
  createRecoveryKey: (serverId: string, replaceRecoveryId: string | null, confirmed: boolean) => invoke<import("./types").RecoveryKeyOutput>("create_recovery_key", { input: { server_id: serverId, replace_recovery_id: replaceRecoveryId, confirmed } }),
  revokeRecoveryKey: (serverId: string, recoveryId: string) => invoke<import("./types").RecoverySettings>("revoke_recovery_key", { serverId, recoveryId }),
  previewRecoveryKey: (key: string) => invoke<import("./types").RecoveryPreview>("preview_recovery_key", { input: { key } }),
  recoverOwnerAccess: (key: string, deviceName: string, confirmed: boolean, replaceExisting: boolean) => invoke<ServerProfile>("recover_owner_access", { input: { key, device_name: deviceName, confirmed, replace_existing: replaceExisting } }),
  exportRecoveryPackage: (key: string, path: string, password: string, confirmed: boolean) => invoke<void>("export_recovery_package", { input: { key, path, password, confirmed } }),
  importRecoveryPackage: (path: string, password: string) => invoke<import("./types").RecoveryKeyOutput>("import_recovery_package", { input: { path, password } }),
  createInvitation: (
    serverId: string,
    memberName: string,
    deviceName: string,
    expiresInSeconds: number,
    targetMemberId: string | null = null,
    administrator = false,
    maxUses = 1,
    memberPolicy?: import("./types").MemberPolicy,
    recipientNames = true,
  ) =>
    invoke<InvitationResult>("create_invitation", {
      input: {
        server_id: serverId,
        member_name: memberName,
        device_name: deviceName,
        target_member_id: targetMemberId,
        administrator,
        max_uses: maxUses,
        member_policy: memberPolicy,
        expires_in_seconds: expiresInSeconds,
        recipient_names: recipientNames,
      },
    }),
  createWireGuardDevice: (
    serverId: string,
    memberName: string,
    deviceName: string,
    targetMemberId: string | null,
    memberPolicy: import("./types").MemberPolicy | undefined,
    path: string | null,
  ) =>
    invoke<import("./types").WireGuardDeviceResult>("create_wireguard_device", {
      input: {
        server_id: serverId,
        member_name: memberName,
        device_name: deviceName,
        target_member_id: targetMemberId,
        member_policy: memberPolicy,
        path,
      },
    }),
  cancelInvitation: (serverId: string, invitationId: string) =>
    invoke<void>("cancel_invitation", { serverId, invitationId }),
  updateMemberPolicy: (serverId: string, memberId: string, policy: import("./types").MemberPolicy) =>
    invoke<MembershipSnapshot>("update_member_policy", { input: { server_id: serverId, member_id: memberId, policy } }),
  renamePerson: (serverId: string, memberId: string, name: string) =>
    invoke<MembershipSnapshot>("rename_member", {
      input: { server_id: serverId, member_id: memberId, name },
    }),
  renameDevice: (serverId: string, deviceId: string, name: string) =>
    invoke<MembershipSnapshot>("rename_device", {
      input: { server_id: serverId, device_id: deviceId, name },
    }),
  revokeDevice: (serverId: string, deviceId: string) =>
    invoke<MembershipSnapshot>("revoke_device", { serverId, deviceId }),
  updateDevicePeerCommunication: (
    serverId: string,
    deviceId: string,
    enabled: boolean,
  ) =>
    invoke<MembershipSnapshot>("update_device_peer_communication", {
      input: { server_id: serverId, device_id: deviceId, enabled },
    }),
  setDevicePair: (serverId: string, deviceId: string, peerDeviceId: string, oneWay: boolean) =>
    invoke<MembershipSnapshot>("set_device_pair", {
      input: { server_id: serverId, device_id: deviceId, peer_device_id: peerDeviceId, one_way: oneWay },
    }),
  removeDevicePair: (serverId: string, deviceId: string, peerDeviceId: string) =>
    invoke<MembershipSnapshot>("remove_device_pair", {
      input: { server_id: serverId, device_id: deviceId, peer_device_id: peerDeviceId },
    }),
  updateDeviceSubnetRoutes: (serverId: string, deviceId: string, routes: string[]) =>
    invoke<MembershipSnapshot>("update_device_subnet_routes", {
      input: { server_id: serverId, device_id: deviceId, routes },
    }),
  createPortForward: (
    serverId: string,
    protocol: PortForwardProtocol,
    publicPort: number,
    deviceId: string,
    devicePort: number,
  ) =>
    invoke<MembershipSnapshot>("create_port_forward", {
      input: {
        server_id: serverId,
        protocol,
        public_port: publicPort,
        device_id: deviceId,
        device_port: devicePort,
        confirmed: true,
      },
    }),
  removePortForward: (
    serverId: string,
    protocol: PortForwardProtocol,
    publicPort: number,
  ) =>
    invoke<MembershipSnapshot>("remove_port_forward", {
      input: { server_id: serverId, protocol, public_port: publicPort },
    }),
  updateMemberAccess: (
    serverId: string,
    memberId: string,
    administrator: boolean,
  ) =>
    invoke<MembershipSnapshot>("update_member_access", {
      input: { server_id: serverId, member_id: memberId, administrator },
    }),
  updateMemberSuspension: (
    serverId: string,
    memberId: string,
    suspended: boolean,
  ) =>
    invoke<MembershipSnapshot>("update_member_suspension", {
      input: { server_id: serverId, member_id: memberId, suspended },
    }),
  revokeMemberDevices: (
    serverId: string,
    memberId: string,
    confirmed: boolean,
  ) =>
    invoke<MembershipSnapshot>("revoke_member_devices", {
      input: { server_id: serverId, member_id: memberId, confirmed },
    }),
  transferOwnership: (serverId: string, destinationDeviceId: string) =>
    invoke<MembershipSnapshot>("transfer_ownership", {
      input: {
        server_id: serverId,
        destination_device_id: destinationDeviceId,
        confirmed: true,
      },
    }),
  previewInvitation: (code: string) => invoke<import("./types").InvitationPreview>("preview_invitation", { code }),
  joinServer: (code: string, names: import("./types").InvitationNames = {}) =>
    invoke<ServerProfile>("join_server", { input: { code, ...names } }),
  /**
   * The VPS change this device left unresolved (on `host`, else the first one), or null. With a login it
   * also asks the VPS (`state`). Android reads `host` inside `input`; the desktop takes it beside it.
   */
  installTransactionStatus: (login: TransactionLogin | null = null, host?: string) =>
    invoke<InstallTransaction | null>("install_transaction_status", transactionArgs(login, host)),
  /** Keeps a committed change (`profile`) or rolls an uncommitted one back; null when nothing is unresolved. */
  resolveInstallTransaction: (login: TransactionLogin, host?: string) =>
    invoke<(InstallTransaction & { profile?: ServerProfile }) | null>("resolve_install_transaction", transactionArgs(login, host)),
  /** Forgets the unresolved change on `host` without asking the VPS; every key is kept. Null when none was recorded. */
  abandonInstallTransaction: (host: string) =>
    invoke<{ host: string; state: "abandoned"; keys_kept: boolean } | null>("abandon_install_transaction", { host }),
  /** Dry run: what the operation would run and change on the VPS. Nothing changes. */
  planServerOperation: (input: PlanServerOperationInput) =>
    invoke<InstallPlan>("plan_server_operation", { input }),
};

function transactionArgs(login: TransactionLogin | null, host: string | undefined): Record<string, unknown> {
  if (!host) return { input: login };
  return isAndroid ? { input: { ...login, host } } : { input: login, host };
}

/** A fresh SSH login for the VPS a transaction names; `authentication` defaults to the saved login. */
export type TransactionLogin = Partial<Pick<UninstallInput,
  "username" | "authentication" | "password" | "private_key_path" | "private_key_passphrase" | "sudo_password">>;

export interface InstallTransaction {
  transaction: string;
  host: string;
  port: number;
  operation: "install" | "uninstall";
  step: "staged" | "armed" | "initialized" | "verified" | "commit_sent" | "committed" | "rolled_back";
  server_id: string | null;
  /** The VPS's answer; null when no login was given. */
  state: "preparing" | "armed" | "committed" | "rolled_back" | "unknown" | null;
}

export type PlanServerOperationInput =
  | ({ operation: "install" } & ProvisionInput)
  | ({ operation: "repair" } & RepairInput)
  | ({ operation: "restore" } & VpsRestoreInput)
  | ({ operation: "uninstall" } & UninstallInput);

export type PlanStep =
  | { kind: "run"; privileged: boolean; command: string; stdin_bytes: number | null }
  | { kind: "upload"; path: string; mode: string; size_bytes: number; sha256: string; content: string | null }
  | { kind: "deferred"; description: string };

export interface InstallPlan {
  operation: "install" | "repair" | "restore" | "uninstall";
  host: string;
  nonce: string;
  discovery: unknown;
  network_preflight: NetworkPreflight | null;
  managed_paths: string[];
  steps: PlanStep[];
}
