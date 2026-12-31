import { useCallback, useEffect, useRef, useState, type Dispatch, type SetStateAction } from "react";
import { api } from "../../api";
import { notify } from "../../components/Toasts";
import { t } from "../../i18n";
import type { ServerProfile, ServerSyncOverview } from "../../types";

const INTERVAL_MS = 60_000;

/** What waits for the user: a server to add, or a device to approve. */
const requests = (overview: ServerSyncOverview) => [
  ...overview.incoming.map((server) => ({ id: server.id, text: t("servers.sync.received", { name: server.name }) })),
  ...overview.devices.filter((device) => !device.trusted).map((device) => ({ id: device.key, text: t("servers.sync.waiting", { device: device.name }) })),
];

/** Exchanges server names and access with the person's other devices through the connected server. */
export function useServerSync(ready: boolean, connectedId: string | null, setServers: Dispatch<SetStateAction<ServerProfile[]>>) {
  const [overview, setOverview] = useState<ServerSyncOverview | null>(null);
  // What was already waiting when the app opened is on the Servers page, not announced again.
  const announced = useRef<Set<string> | null>(null);

  const sync = useCallback(async () => {
    try {
      if (!announced.current) {
        const saved = await api.syncServers(null);
        announced.current = new Set(requests(saved).map((request) => request.id));
        setOverview(saved);
      }
      const next = await api.syncServers(connectedId);
      setOverview(next);
      for (const request of requests(next)) {
        if (announced.current.has(request.id)) continue;
        announced.current.add(request.id);
        notify(request.text, "info");
      }
      if (!connectedId) return;
      const names = new Map((await api.listServers()).map((server) => [server.id, server.name]));
      setServers((servers) => servers.some((server) => (names.get(server.id) ?? server.name) !== server.name)
        ? servers.map((server) => ({ ...server, name: names.get(server.id) ?? server.name })) : servers);
    } catch {
      setOverview((current) => current && { ...current, failed: connectedId !== null });
    }
  }, [connectedId, setServers]);

  useEffect(() => {
    if (!ready) return;
    const run = () => { if (document.visibilityState === "visible") void sync(); };
    run();
    const timer = window.setInterval(run, INTERVAL_MS);
    document.addEventListener("visibilitychange", run);
    return () => { window.clearInterval(timer); document.removeEventListener("visibilitychange", run); };
  }, [ready, sync]);

  return { overview, sync };
}
