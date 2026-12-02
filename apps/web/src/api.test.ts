import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, getAccessToken, refreshAccessToken, setAccessToken } from "./api";
import { bootstrapSession, loginSession } from "./session";

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });
}

describe("API session lifecycle", () => {
  beforeEach(() => {
    setAccessToken("");
    vi.stubGlobal("fetch", vi.fn());
  });

  afterEach(() => {
    setAccessToken("");
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("logs in, keeps the access token in memory, and loads the account", async () => {
    const fetchMock = vi.mocked(fetch);
    fetchMock
      .mockResolvedValueOnce(jsonResponse({ data: { accessToken: "access-token" } }))
      .mockResolvedValueOnce(jsonResponse({ data: { id: "user-1", username: "alice" } }));

    const account = await loginSession("alice", "long-password");

    expect(account.username).toBe("alice");
    expect(getAccessToken()).toBe("access-token");
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: "POST", credentials: "include" });
    expect(fetchMock.mock.calls[1][1]).toMatchObject({ credentials: "include" });
  });

  it("refreshes the cookie session after page reload before requesting the account", async () => {
    const fetchMock = vi.mocked(fetch);
    fetchMock
      .mockResolvedValueOnce(jsonResponse({ data: { accessToken: "refreshed-token" } }))
      .mockResolvedValueOnce(jsonResponse({ data: { id: "user-1", username: "alice" } }));

    const account = await bootstrapSession();

    expect(account.id).toBe("user-1");
    expect(getAccessToken()).toBe("refreshed-token");
    expect(fetchMock.mock.calls[0][0]).toBe("/api/v1/auth/refresh");
    expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: "POST", credentials: "include" });
    expect(fetchMock.mock.calls[1][1]).toMatchObject({ credentials: "include" });
  });

  it("coalesces concurrent 401 responses into one refresh and retries each request once", async () => {
    const fetchMock = vi.mocked(fetch);
    setAccessToken("expired-token");
    let protectedCalls = 0;
    let refreshCalls = 0;
    fetchMock.mockImplementation(async (input) => {
      if (String(input).endsWith("/auth/refresh")) {
        refreshCalls += 1;
        await new Promise((resolve) => setTimeout(resolve, 10));
        return jsonResponse({ data: { accessToken: "new-token" } });
      }
      protectedCalls += 1;
      if (protectedCalls <= 2) return jsonResponse({ code: "UNAUTHORIZED" }, 401);
      return jsonResponse({ data: { ok: true } });
    });

    const results = await Promise.all([api<{ ok: boolean }>("/resource/a"), api<{ ok: boolean }>("/resource/b")]);

    expect(results).toEqual([{ ok: true }, { ok: true }]);
    expect(refreshCalls).toBe(1);
    expect(protectedCalls).toBe(4);
    expect(getAccessToken()).toBe("new-token");
  });

  it("clears the access token and does not retry indefinitely when refresh fails", async () => {
    const fetchMock = vi.mocked(fetch);
    setAccessToken("expired-token");
    fetchMock
      .mockResolvedValueOnce(jsonResponse({ code: "UNAUTHORIZED" }, 401))
      .mockResolvedValueOnce(jsonResponse({ code: "UNAUTHORIZED" }, 401));

    await expect(api("/private")).rejects.toThrow("UNAUTHORIZED");
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(getAccessToken()).toBe("");
  });

  it("rejects a failed bootstrap refresh and clears any in-memory access token", async () => {
    const fetchMock = vi.mocked(fetch);
    setAccessToken("old-token");
    fetchMock.mockResolvedValueOnce(jsonResponse({ code: "UNAUTHORIZED" }, 401));

    await expect(refreshAccessToken()).rejects.toThrow("UNAUTHORIZED");
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(getAccessToken()).toBe("");
  });

  it("reports an unavailable group key wrap without retrying a non-401 response", async () => {
    const fetchMock = vi.mocked(fetch);
    setAccessToken("valid-access-token");
    fetchMock.mockResolvedValueOnce(jsonResponse({
      code: "KEY_NOT_AVAILABLE",
      message: "No wrapped key exists for this account and epoch"
    }, 422));

    await expect(api("/groups/group-1/epochs/epoch-1/key-wrap"))
      .rejects.toThrow("No wrapped key exists for this account and epoch");
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
