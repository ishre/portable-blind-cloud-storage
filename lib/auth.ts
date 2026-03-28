/**
 * Authentication utilities for JWT token management.
 *
 * Tokens are minted by POST /api/auth/token (HS256, PBCS_JWT_SECRET) so the
 * browser never sees the signing key. Replace with a real IdP in production.
 */

/**
 * Requests a JWT from the Next.js API route (signed with PBCS_JWT_SECRET).
 *
 * @param userId - User identifier bound into the token `sub` claim
 * @returns JWT string accepted by pbcs-key-server
 */
export async function fetchJwtToken(userId: string): Promise<string> {
  if (!userId || userId.trim().length === 0) {
    throw new Error("User ID cannot be empty");
  }

  const response: Response = await fetch("/api/auth/token", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ userId: userId.trim() }),
  });

  if (!response.ok) {
    let detail: string = response.statusText;
    try {
      const err: unknown = await response.json();
      if (
        err !== null &&
        typeof err === "object" &&
        "error" in err &&
        typeof (err as { error: unknown }).error === "string"
      ) {
        detail = (err as { error: string }).error;
      }
    } catch {
      /* use statusText */
    }
    throw new Error(`Failed to obtain JWT: HTTP ${response.status} ${detail}`);
  }

  const data: unknown = await response.json();
  if (
    data === null ||
    typeof data !== "object" ||
    !("token" in data) ||
    typeof (data as { token: unknown }).token !== "string"
  ) {
    throw new Error("Invalid token response from server");
  }

  return (data as { token: string }).token;
}

/**
 * Extracts user ID from JWT token (client-side, for display purposes only).
 * 
 * Security: This is for UI display only. Server-side validation is authoritative.
 * 
 * @param token - JWT token string
 * @returns User ID from 'sub' claim, or null if invalid
 */
export function getUserIdFromToken(token: string): string | null {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) {
      return null;
    }

    // Decode payload (add padding if needed)
    let payload = parts[1];
    while (payload.length % 4) {
      payload += "=";
    }
    payload = payload.replace(/-/g, "+").replace(/_/g, "/");

    const decoded = JSON.parse(atob(payload));
    return decoded.sub || null;
  } catch (error) {
    return null;
  }
}
