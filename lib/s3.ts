/**
 * Encrypted S3 backup support.
 * 
 * Security: Only ciphertext and IV are uploaded to S3.
 * Plaintext NEVER touches S3.
 * 
 * Uses pre-signed URLs from backend for secure access.
 * IndexedDB remains the source of truth.
 */

import { uint8ArrayToBase64, base64ToUint8Array } from "./encoding";

// Get S3 presign API URL from environment variable (client-side)
// Defaults to relative path for Next.js API routes
const PRESIGN_API_URL: string =
  process.env.NEXT_PUBLIC_S3_PRESIGN_API || "/api/s3/presign";

/**
 * Request payload for pre-signed URL generation.
 */
interface PresignRequest {
  user_id: string;
  item_id: string;
  operation: "upload" | "download" | "delete";
}

/**
 * Response payload from pre-signed URL generation.
 */
interface PresignResponse {
  url: string;
  s3Key: string;
}

/**
 * Gets a pre-signed URL from the backend for S3 operation.
 * 
 * @param userId - User identifier
 * @param itemId - Item identifier
 * @param operation - "upload" or "download"
 * @returns Promise resolving to pre-signed URL and S3 key
 * @throws Error if request fails
 */
async function getPresignedUrl(
  userId: string,
  itemId: string,
  operation: "upload" | "download"
): Promise<{ url: string; s3Key: string }> {
  if (!userId || userId.trim().length === 0) {
    throw new Error("User ID cannot be empty");
  }

  if (!itemId || itemId.trim().length === 0) {
    throw new Error("Item ID cannot be empty");
  }

  const payload: PresignRequest = {
    user_id: userId,
    item_id: itemId,
    operation: operation,
  };

  let response: Response;
  try {
    response = await fetch(PRESIGN_API_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
    });
  } catch (error) {
    throw new Error(
      `Network error while getting pre-signed URL: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  if (!response.ok) {
    const statusText: string = response.statusText;
    const statusCode: number = response.status;
    throw new Error(
      `Failed to get pre-signed URL: HTTP ${statusCode} ${statusText}`
    );
  }

  let data: PresignResponse;
  try {
    data = await response.json();
  } catch (error) {
    throw new Error(
      `Failed to parse pre-signed URL response: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  if (!data.url || !data.s3Key) {
    throw new Error("Invalid pre-signed URL response: missing url or s3Key");
  }

  return {
    url: data.url,
    s3Key: data.s3Key,
  };
}

/**
 * Uploads encrypted blob to S3 using pre-signed URL.
 * 
 * Upload format: JSON blob containing ciphertext and IV only.
 * No metadata secrets are included.
 * 
 * @param ciphertext - Encrypted data (Uint8Array)
 * @param iv - IV used for encryption (Uint8Array)
 * @param userId - User identifier
 * @param itemId - Item identifier
 * @returns Promise resolving to S3 key
 * @throws Error if upload fails
 */
export async function uploadEncryptedBlob(
  ciphertext: Uint8Array,
  iv: Uint8Array,
  userId: string,
  itemId: string
): Promise<string> {
  if (ciphertext.length === 0) {
    throw new Error("Ciphertext cannot be empty");
  }

  if (iv.length !== 12) {
    throw new Error(`Invalid IV length: expected 12 bytes, got ${iv.length}`);
  }

  // Get pre-signed URL for upload
  const { url, s3Key } = await getPresignedUrl(userId, itemId, "upload");

  // Create upload payload: ciphertext + IV only (no metadata secrets)
  // Using JSON format for simplicity (could use binary format)
  const uploadPayload = {
    ciphertext_b64: uint8ArrayToBase64(ciphertext),
    iv_b64: uint8ArrayToBase64(iv),
  };

  const uploadBody: string = JSON.stringify(uploadPayload);

  // Upload to S3 using pre-signed URL
  let uploadResponse: Response;
  try {
    uploadResponse = await fetch(url, {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
      },
      body: uploadBody,
    });
  } catch (error) {
    throw new Error(
      `Network error while uploading to S3: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  if (!uploadResponse.ok) {
    const statusText: string = uploadResponse.statusText;
    const statusCode: number = uploadResponse.status;
    throw new Error(
      `S3 upload failed: HTTP ${statusCode} ${statusText}`
    );
  }

  return s3Key;
}

/**
 * Downloads encrypted blob from S3 using pre-signed URL.
 * 
 * @param s3Key - S3 key of the encrypted blob
 * @param userId - User identifier
 * @param itemId - Item identifier
 * @returns Promise resolving to object with ciphertext and IV
 * @throws Error if download fails
 */
export async function downloadEncryptedBlob(
  s3Key: string,
  userId: string,
  itemId: string
): Promise<{ ciphertext: Uint8Array; iv: Uint8Array }> {
  if (!s3Key || s3Key.trim().length === 0) {
    throw new Error("S3 key cannot be empty");
  }

  // Get pre-signed URL for download
  const { url } = await getPresignedUrl(userId, itemId, "download");

  // Download from S3
  let downloadResponse: Response;
  try {
    downloadResponse = await fetch(url, {
      method: "GET",
    });
  } catch (error) {
    throw new Error(
      `Network error while downloading from S3: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  if (!downloadResponse.ok) {
    const statusText: string = downloadResponse.statusText;
    const statusCode: number = downloadResponse.status;
    throw new Error(
      `S3 download failed: HTTP ${statusCode} ${statusText}`
    );
  }

  // Parse response (JSON format)
  let data: { ciphertext_b64: string; iv_b64: string };
  try {
    data = await downloadResponse.json();
  } catch (error) {
    throw new Error(
      `Failed to parse S3 download response: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  if (!data.ciphertext_b64 || !data.iv_b64) {
    throw new Error("Invalid S3 download response: missing ciphertext_b64 or iv_b64");
  }

  // Decode base64 to Uint8Array
  try {
    const ciphertext: Uint8Array = base64ToUint8Array(data.ciphertext_b64);
    const iv: Uint8Array = base64ToUint8Array(data.iv_b64);

    if (iv.length !== 12) {
      throw new Error(`Invalid IV length in S3 blob: expected 12 bytes, got ${iv.length}`);
    }

    return { ciphertext, iv };
  } catch (error) {
    throw new Error(
      `Failed to decode S3 blob: ${error instanceof Error ? error.message : String(error)}`
    );
  }
}

/**
 * Deletes an encrypted blob from S3 using pre-signed URL.
 * 
 * @param s3Key - S3 key of the encrypted blob to delete
 * @param userId - User identifier
 * @param itemId - Item identifier
 * @throws Error if deletion fails
 */
export async function deleteEncryptedBlob(
  s3Key: string,
  userId: string,
  itemId: string
): Promise<void> {
  if (!s3Key || s3Key.trim().length === 0) {
    throw new Error("S3 key cannot be empty");
  }

  // Get pre-signed URL for delete
  const { url } = await getPresignedUrl(userId, itemId, "delete");

  // Delete from S3 using pre-signed URL
  let deleteResponse: Response;
  try {
    deleteResponse = await fetch(url, {
      method: "DELETE",
    });
  } catch (error) {
    throw new Error(
      `Network error while deleting from S3: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  if (!deleteResponse.ok) {
    const statusText: string = deleteResponse.statusText;
    const statusCode: number = deleteResponse.status;
    throw new Error(
      `S3 delete failed: HTTP ${statusCode} ${statusText}`
    );
  }
}

/**
 * Lists all S3 keys for a user (for sync operations).
 * 
 * Note: This requires a backend endpoint that lists S3 objects.
 * For now, this is a placeholder that would need backend support.
 * 
 * @param userId - User identifier
 * @returns Promise resolving to array of S3 keys
 * @throws Error if listing fails
 */
export async function listUserS3Keys(userId: string): Promise<string[]> {
  // This would require a backend endpoint like POST /api/s3/list
  // For now, return empty array (sync will happen on-demand)
  // In a full implementation, this would query S3 via backend
  return [];
}

