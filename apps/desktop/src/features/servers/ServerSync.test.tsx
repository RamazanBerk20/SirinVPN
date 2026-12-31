import { act, cleanup, fireEvent, render, renderHook, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { ServerProfile, ServerSyncOverview } from "../../types";
import { ServerSync } from "./ServerSync";
import { useServerSync } from "./useServerSync";

const mocks = vi.hoisted(() => ({
  api: { syncServers: vi.fn(), listServers: vi.fn(), trustSyncDevice: vi.fn(), sharedServerCode: vi.fn(), dismissSharedServer: vi.fn() },
  notify: vi.fn(),
}));
vi.mock("../../api", () => ({ api: mocks.api }));
vi.mock("../../components/Toasts", () => ({ notify: mocks.notify }));

const saved = { id: "hollanda", name: "Hollanda" } as ServerProfile;
const empty: ServerSyncOverview = { code: "11111 22222 33333 44444", devices: [], incoming: [], unsupported: [], failed: false };
const incoming = { id: "share", name: "İstanbul", host: "203.0.113.7", sender_name: "RBSERAZER", sender_code: "55555 66666 77777 88888", expires_at_unix: 1 };
const phone = { key: "phone", name: "RBS25+", code: "12345 12345 12345 12345", trusted: false, missing: [{ server_id: "hollanda", state: "prepare" as const }] };

beforeEach(() => vi.resetAllMocks());
afterEach(cleanup);

it("announces only new requests and applies names changed on another device", async () => {
  mocks.api.syncServers.mockResolvedValueOnce({ ...empty, devices: [phone] }).mockResolvedValue({ ...empty, devices: [phone], incoming: [incoming] });
  mocks.api.listServers.mockResolvedValue([{ ...saved, name: "Amsterdam" }]);
  const setServers = vi.fn();
  const { result } = renderHook(() => useServerSync(true, "hollanda", setServers));
  await waitFor(() => expect(setServers).toHaveBeenCalled());
  expect(mocks.api.syncServers.mock.calls).toEqual([[null], ["hollanda"]]);
  const update = setServers.mock.calls[0][0] as (servers: ServerProfile[]) => ServerProfile[];
  expect(update([saved])[0].name).toBe("Amsterdam");
  const current = [{ ...saved, name: "Amsterdam" }];
  expect(update(current)).toBe(current);
  await act(() => result.current.sync());
  expect(mocks.notify).toHaveBeenCalledTimes(1);
  expect(mocks.notify.mock.calls[0][0]).toContain("İstanbul");
  mocks.api.syncServers.mockRejectedValue(new Error("offline"));
  await act(() => result.current.sync());
  expect(result.current.overview).toMatchObject({ failed: true, incoming: [incoming] });
});

it("shows the code to compare, approves a device and adds a received server only while disconnected", async () => {
  mocks.api.trustSyncDevice.mockResolvedValue(undefined);
  mocks.api.sharedServerCode.mockResolvedValue({ code: "sirin1.code" });
  const onAdd = vi.fn(), onChanged = vi.fn().mockResolvedValue(undefined);
  const view = (disconnected: boolean) => <ServerSync overview={{ ...empty, devices: [phone], incoming: [incoming] }} servers={[saved]} disconnected={disconnected} onAdd={onAdd} onChanged={onChanged} />;
  const { rerender } = render(view(false));
  for (const code of [phone.code, incoming.sender_code, empty.code!]) screen.getByText(code);
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "Add server" }).disabled).toBe(true);
  fireEvent.click(screen.getByRole("button", { name: "Approve device" }));
  await waitFor(() => expect(onChanged).toHaveBeenCalled());
  expect(mocks.api.trustSyncDevice).toHaveBeenCalledWith("phone", true);
  rerender(view(true));
  await waitFor(() => expect(screen.getByRole<HTMLButtonElement>("button", { name: "Add server" }).disabled).toBe(false));
  fireEvent.click(screen.getByRole("button", { name: "Add server" }));
  await waitFor(() => expect(onAdd).toHaveBeenCalledWith("sirin1.code"));
});
