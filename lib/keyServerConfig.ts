/**
 * Same-origin prefix for all browser → key server traffic (see `app/api/key-server/[...path]`).
 * Avoids CORS and https→http mixed-content failures.
 */
export const KEY_SERVER_PROXY_PREFIX: string = "/api/key-server";

/**
 * Logical upstream URL for error messages (actual TCP target is proxied server-side).
 */
export function getKeyServerBaseUrl(): string {
  const raw: string | undefined = process.env.NEXT_PUBLIC_KEY_SERVER_URL;
  const trimmed: string = typeof raw === "string" ? raw.trim() : "";
  if (trimmed.length > 0) {
    return trimmed.replace(/\/+$/, "");
  }
  return "http://127.0.0.1:9000";
}

/** Base URL used by browser `fetch` (same-origin Next.js proxy). */
export function getKeyServerFetchBase(): string {
  return KEY_SERVER_PROXY_PREFIX;
}

/**
 * Best-effort detail when `response.ok` is false (helps debug 401/404 vs opaque fetch errors).
 */
export async function describeKeyServerError(response: Response): Promise<string> {
  const statusLine: string = `${response.status} ${response.statusText}`.trim();
  try {
    const text: string = await response.text();
    const snippet: string = text.trim().slice(0, 400);
    if (snippet.length > 0) {
      return `${statusLine}: ${snippet}`;
    }
  } catch {
    /* ignore */
  }
  return statusLine;
}
