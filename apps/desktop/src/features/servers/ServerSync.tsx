import { DeviceMobile, Database } from "@phosphor-icons/react";
import { useState } from "react";
import { api } from "../../api";
import { InlineError } from "../../components/ui";
import { formatList, t } from "../../i18n";
import { errorMessage } from "../../lib/errors";
import type { ServerProfile, ServerSyncOverview } from "../../types";
import { SettingsNotice } from "../settings/SettingsParts";

/** The Servers page's sync card: servers other devices sent, and devices waiting for this one's approval. */
export function ServerSync({ overview, servers, disconnected, onAdd, onChanged }: {
  overview: ServerSyncOverview;
  servers: ServerProfile[];
  /** Joining a server needs the tunnel down. */
  disconnected: boolean;
  onAdd: (code: string) => void;
  onChanged: () => Promise<void>;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = async (action: () => Promise<void>, fallback: string) => {
    setBusy(true);
    setError(null);
    try { await action(); } catch (reason) { setError(errorMessage(reason, fallback)); } finally { setBusy(false); }
  };
  const serverName = (id: string) => servers.find((server) => server.id === id)?.name ?? id;
  const trust = (key: string, trusted: boolean) => run(async () => { await api.trustSyncDevice(key, trusted); await onChanged(); }, t("common.error.localSave"));
  if (!overview.code && !overview.unsupported.length) return null;
  return <section className="settings-card server-sync" aria-labelledby="server-sync-title" aria-busy={busy}>
    <h2 id="server-sync-title">{t("servers.sync.title")}</h2>
    <p>{t("servers.sync.summary")}</p>
    {error && <InlineError message={error} />}
    {overview.incoming.map((server) => <article key={server.id} className="server-sync-row">
      <Database size={22} aria-hidden="true" />
      <div>
        <h3 dir="auto">{server.name}</h3>
        <p>{t("servers.sync.from", { host: server.host, device: server.sender_name || t("servers.sync.unknownDevice") })}</p>
        {server.sender_code && <p>{t("servers.sync.compareSender", { device: server.sender_name || t("servers.sync.unknownDevice") })} <code dir="ltr">{server.sender_code}</code></p>}
        {!disconnected && <p>{t("servers.sync.disconnectFirst")}</p>}
        <div className="server-sync-actions">
          <button type="button" className="primary-button" disabled={busy || !disconnected}
            onClick={() => void run(async () => onAdd((await api.sharedServerCode(server.id)).code), t("servers.sync.openError"))}>{t("servers.add")}</button>
          <button type="button" className="text-button" disabled={busy}
            onClick={() => void run(async () => { await api.dismissSharedServer(server.id); await onChanged(); }, t("common.error.localSave"))}>{t("servers.sync.dismiss")}</button>
        </div>
      </div>
    </article>)}
    {overview.devices.map((device) => <article key={device.key} className="server-sync-row">
      <DeviceMobile size={22} aria-hidden="true" />
      <div>
        <h3 dir="auto">{device.name}</h3>
        {device.trusted ? <>
          {device.missing.map((server) => <p key={server.server_id}>{t(`servers.sync.state.${server.state}`, { name: serverName(server.server_id), device: device.name })}</p>)}
          {!device.missing.length && <p>{t("servers.sync.complete")}</p>}
          <div className="server-sync-actions"><button type="button" className="text-button" disabled={busy} onClick={() => void trust(device.key, false)}>{t("servers.sync.stop")}</button></div>
        </> : <>
          <p>{t("servers.sync.lacks", { names: formatList(device.missing.map((server) => serverName(server.server_id))) })}</p>
          <p>{t("servers.sync.compareDevice", { device: device.name })} <code dir="ltr">{device.code}</code></p>
          <div className="server-sync-actions"><button type="button" className="primary-button" disabled={busy} onClick={() => void trust(device.key, true)}>{t("servers.sync.approve")}</button></div>
        </>}
      </div>
    </article>)}
    {overview.code && <p className="server-sync-own">{t("servers.sync.ownCode")} <code dir="ltr">{overview.code}</code></p>}
    {overview.unsupported.length > 0 && <SettingsNotice>{t("servers.sync.unsupported", { names: formatList(overview.unsupported.map(serverName)) })}</SettingsNotice>}
    {overview.failed && <p role="status">{t("servers.sync.failed")}</p>}
  </section>;
}
