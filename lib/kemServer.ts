/**
 * Key server interaction for Give/Take KEM operations.
 * Handles HTTP communication with the Rust key server for KEM state storage/retrieval.
 */

import { type KemState } from "./kem";
import {
  describeKeyServerError,
  getKeyServerBaseUrl,
  getKeyServerFetchBase,
} from "./keyServerConfig";

/**
 * Response structure from KEM Give endpoint.
 */
interface KemGiveResponse {
  success: boolean;
  message: string;
}

/**
 * Response structure from KEM Take endpoint.
 * 
 * PBCS Paper Alignment:
 * - Includes server_timestamp for equivocation detection
 * - Client can detect if server serves different KEM states to different requests
 */
interface KemTakeResponse {
  kem_state: KemState;
  /** Server timestamp of last update (for equivocation detection) */
  server_timestamp: number;
}

/**
 * GIVE phase: Stores KEM state on the server.
 * 
 * PBCS Protocol:
 * - Client encapsulates mk using IBOPRF output
 * - Client sends encrypted mk + integrity tag to server
 * - Server stores KEM state (opaque, cannot decrypt mk)
 * 
 * Security:
 * - KEM state is bound to authenticated user_id (from JWT)
 * - Server never learns mk (stored encrypted)
 * 
 * @param jwtToken - JWT token for authentication
 * @param kemState - KEM state to store (encrypted mk + integrity tag)
 * @throws Error if server request fails
 */
export async function kemGive(
  jwtToken: string,
  kemState: KemState
): Promise<void> {
  if (!jwtToken || jwtToken.trim().length === 0) {
    throw new Error("JWT token cannot be empty");
  }

  let response: Response;
  try {
    response = await fetch(`${getKeyServerFetchBase()}/kem/give`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${jwtToken}`,
      },
      body: JSON.stringify({
        kem_state: kemState,
      }),
    });
  } catch (error) {
    const msg: string =
      error instanceof Error ? error.message : String(error);
    throw new Error(
      `Network error while storing KEM state (proxied; upstream ${getKeyServerBaseUrl()}): ${msg}.`
    );
  }

  if (!response.ok) {
    const detail: string = await describeKeyServerError(response);
    throw new Error(`Key server rejected KEM Give request: ${detail}`);
  }

  let data: KemGiveResponse;
  try {
    data = await response.json();
  } catch (error) {
    throw new Error(
      `Failed to parse server response: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  if (!data.success) {
    throw new Error(`KEM Give failed: ${data.message}`);
  }
}

/**
 * TAKE phase: Retrieves KEM state from the server.
 * 
 * PBCS Paper Alignment (Chen et al., USENIX Security):
 * - Client authenticates (JWT token)
 * - Client requests KEM state for their user_id
 * - Server returns stored KEM state (encrypted mk + integrity tag + version + timestamp)
 * - Client decapsulates mk using IBOPRF output + KEM state
 * - Client verifies version to detect replay attacks
 * - Client can detect equivocation by comparing server timestamps
 * 
 * Malicious Server Detection:
 * - Version enables detection of stale KEM state replay
 * - Server timestamp enables detection of equivocation (serving different KEM states)
 * 
 * Security:
 * - Only authenticated user can retrieve their own KEM state
 * - Server returns opaque data (cannot decrypt mk)
 * 
 * @param jwtToken - JWT token for authentication
 * @returns KEM state and server metadata from server
 * @throws Error if server request fails or KEM state not found
 */
export async function kemTake(jwtToken: string): Promise<KemTakeResponse> {
  if (!jwtToken || jwtToken.trim().length === 0) {
    throw new Error("JWT token cannot be empty");
  }

  let response: Response;
  try {
    response = await fetch(`${getKeyServerFetchBase()}/kem/take`, {
      method: "GET",
      headers: {
        "Authorization": `Bearer ${jwtToken}`,
      },
    });
  } catch (error) {
    const msg: string =
      error instanceof Error ? error.message : String(error);
    throw new Error(
      `Network error while retrieving KEM state (proxied; upstream ${getKeyServerBaseUrl()}): ${msg}.`
    );
  }

  if (!response.ok) {
    const statusCode: number = response.status;
    if (statusCode === 404) {
      throw new Error("KEM state not found - user may need to initialize");
    }
    const detail: string = await describeKeyServerError(response);
    throw new Error(`Key server rejected KEM Take request: ${detail}`);
  }

  let data: KemTakeResponse;
  try {
    data = await response.json();
  } catch (error) {
    throw new Error(
      `Failed to parse server response: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  if (!data.kem_state) {
    throw new Error("Server response missing KEM state");
  }

  // PBCS Paper Alignment: Return full response including server timestamp
  // Client can use server_timestamp to detect equivocation (server serving different KEM states)
  return data;
}

/**
 * Deletes KEM state on the key server for the authenticated JWT identity.
 * Used when the user forgot the password and accepts losing encrypted data.
 */
export async function resetKemStateOnServer(jwtToken: string): Promise<void> {
  if (!jwtToken || jwtToken.trim().length === 0) {
    throw new Error("JWT token cannot be empty");
  }

  let response: Response;
  try {
    response = await fetch(`${getKeyServerFetchBase()}/kem/reset`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${jwtToken}`,
      },
      body: "{}",
    });
  } catch (error) {
    const msg: string =
      error instanceof Error ? error.message : String(error);
    throw new Error(
      `Network error while resetting KEM state (proxied; upstream ${getKeyServerBaseUrl()}): ${msg}`
    );
  }

  if (!response.ok) {
    const detail: string = await describeKeyServerError(response);
    throw new Error(`Key server rejected KEM reset: ${detail}`);
  }
}
