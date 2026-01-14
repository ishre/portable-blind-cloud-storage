/**
 * Key server interaction for IBOPRF evaluation.
 * Handles HTTP communication with the Rust key server.
 */

import { uint8ArrayToBase64, base64ToUint8Array } from "./encoding";

// Get key server URL from environment variable (client-side)
// Defaults to localhost for development
const KEY_SERVER_BASE_URL: string =
  process.env.NEXT_PUBLIC_KEY_SERVER_URL || "http://127.0.0.1:9000";
const KEY_SERVER_URL: string = `${KEY_SERVER_BASE_URL}/oprf/evaluate`;

/**
 * Response structure from the key server.
 */
interface OprfResponse {
  request_id: string;
  evaluated_element_b64: string;
}

/**
 * Calls the key server to evaluate a blinded element.
 * 
 * Protocol:
 * 1. Send blinded element (compressed Ristretto point, 32 bytes) as base64
 * 2. Server applies identity-bound secret and returns evaluated point
 * 3. Return evaluated point as Uint8Array (32 bytes)
 * 
 * @param userId - User identifier for identity binding
 * @param blindedElement - Blinded Ristretto point (32 bytes, compressed)
 * @returns Evaluated Ristretto point from server (32 bytes, compressed)
 * @throws Error if server request fails or response is invalid
 */
export async function callKeyServer(
  userId: string,
  blindedElement: Uint8Array
): Promise<Uint8Array> {
  if (blindedElement.length !== 32) {
    throw new Error(
      `Invalid blinded element length: expected 32 bytes, got ${blindedElement.length}`
    );
  }

  if (!userId || userId.trim().length === 0) {
    throw new Error("User ID cannot be empty");
  }

  // Encode blinded element as base64
  const blindedElementB64: string = uint8ArrayToBase64(blindedElement);

  let response: Response;
  try {
    response = await fetch(KEY_SERVER_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        user_id: userId,
        blinded_element_b64: blindedElementB64,
      }),
    });
  } catch (error) {
    throw new Error(
      `Network error while calling key server: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  if (!response.ok) {
    const statusText: string = response.statusText;
    const statusCode: number = response.status;
    throw new Error(
      `Key server rejected request: HTTP ${statusCode} ${statusText}`
    );
  }

  let data: OprfResponse;
  try {
    data = await response.json();
  } catch (error) {
    throw new Error(
      `Failed to parse server response: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  if (!data.evaluated_element_b64) {
    throw new Error("Server response missing evaluated_element_b64 field");
  }

  // Decode evaluated element from base64
  let evaluatedElement: Uint8Array;
  try {
    evaluatedElement = base64ToUint8Array(data.evaluated_element_b64);
  } catch (error) {
    throw new Error(
      `Failed to decode evaluated element: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  if (evaluatedElement.length !== 32) {
    throw new Error(
      `Invalid evaluated element length: expected 32 bytes, got ${evaluatedElement.length}`
    );
  }

  return evaluatedElement;
}
