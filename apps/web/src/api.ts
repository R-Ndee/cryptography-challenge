const base = "/api/v1";

let accessToken = "";
let refreshInFlight: Promise<string> | null = null;
export function setAccessToken(token: string): void { accessToken = token; }
export function getAccessToken(): string { return accessToken; }

function notifySessionExpired(): void {
  if (typeof window !== "undefined") window.dispatchEvent(new Event("cryptex:session-expired"));
}

async function responseBody(response: Response): Promise<{ data?: unknown; code?: string; message?: string }> {
  if (response.status === 204) return {};
  return response.json().catch(() => ({ code: "INTERNAL_ERROR", message: "Invalid server response" }));
}

export async function refreshAccessToken(): Promise<string> {
  if (refreshInFlight) return refreshInFlight;
  refreshInFlight = (async () => {
    const response = await fetch(`${base}/auth/refresh`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "include"
    });
    const body = await responseBody(response);
    const token = (body.data as { accessToken?: unknown } | undefined)?.accessToken;
    if (!response.ok || typeof token !== "string") {
      throw new Error(body.message ?? body.code ?? "Session refresh failed");
    }
    setAccessToken(token);
    return token;
  })().catch((cause: unknown) => {
    setAccessToken("");
    notifySessionExpired();
    throw cause;
  }).finally(() => {
    refreshInFlight = null;
  });
  return refreshInFlight;
}

async function send(path: string, options: RequestInit, token: string): Promise<{ response: Response; body: { data?: unknown; code?: string; message?: string } }> {
  const headers = new Headers(options.headers);
  headers.set("Content-Type", "application/json");
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const response = await fetch(`${base}${path}`, { ...options, headers, credentials: "include" });
  return { response, body: await responseBody(response) };
}

export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  const sentToken = accessToken;
  let { response, body } = await send(path, options, sentToken);
  if (response.status === 401 && sentToken && path !== "/auth/login" && path !== "/auth/refresh") {
    if (accessToken === sentToken) await refreshAccessToken();
    const retry = await send(path, options, accessToken);
    response = retry.response;
    body = retry.body;
    if (response.status === 401) {
      setAccessToken("");
      notifySessionExpired();
    }
  }
  if (!response.ok) throw new Error(body.message ?? body.code ?? "Request failed");
  return body.data as T;
}
