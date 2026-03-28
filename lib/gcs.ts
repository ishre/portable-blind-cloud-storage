/**
 * Encrypted Google Cloud Storage backup.
 *
 * All traffic goes to same-origin Next.js routes (/api/gcs/*); Node uses the SDK to talk to GCS.
 * No browser requests to storage.googleapis.com (avoids bucket CORS configuration).
 */

import { uint8ArrayToBase64, base64ToUint8Array } from "./encoding";

const GCS_UPLOAD_API_URL: string =
  process.env.NEXT_PUBLIC_GCS_UPLOAD_API || "/api/gcs/upload";
const GCS_READ_API_URL: string =
  process.env.NEXT_PUBLIC_GCS_READ_API || "/api/gcs/read";
const GCS_DELETE_API_URL: string =
  process.env.NEXT_PUBLIC_GCS_DELETE_API || "/api/gcs/delete";

export interface GcsUploadProgress {
  phase: "presign" | "upload";
  percent: number;
}

export type GcsUploadProgressCallback = (p: GcsUploadProgress) => void;

/**
 * POST JSON to same-origin API with XMLHttpRequest upload progress.
 */
function postJsonWithUploadProgress(
  url: string,
  body: string,
  onProgress: (loaded: number, total: number) => void
): Promise<{ s3Key: string }> {
  return new Promise((resolve, reject) => {
    const xhr: XMLHttpRequest = new XMLHttpRequest();
    xhr.open("POST", url);
    xhr.setRequestHeader("Content-Type", "application/json");

    xhr.upload.onprogress = (event: ProgressEvent) => {
      if (event.lengthComputable && event.total > 0) {
        onProgress(event.loaded, event.total);
      }
    };

    xhr.onload = (): void => {
      if (xhr.status >= 200 && xhr.status < 300) {
        try {
          const data: unknown = JSON.parse(xhr.responseText) as unknown;
          if (
            data === null ||
            typeof data !== "object" ||
            !("s3Key" in data) ||
            typeof (data as { s3Key: unknown }).s3Key !== "string"
          ) {
            reject(new Error("Invalid upload response: missing s3Key"));
            return;
          }
          resolve({ s3Key: (data as { s3Key: string }).s3Key });
        } catch {
          reject(new Error("Invalid upload response JSON"));
        }
        return;
      }

      try {
        const err: unknown = JSON.parse(xhr.responseText) as unknown;
        if (
          err !== null &&
          typeof err === "object" &&
          "error" in err &&
          typeof (err as { error: unknown }).error === "string"
        ) {
          reject(
            new Error(
              `${(err as { error: string }).error}${
                "message" in err &&
                typeof (err as { message: unknown }).message === "string"
                  ? `: ${(err as { message: string }).message}`
                  : ""
              }`
            )
          );
          return;
        }
      } catch {
        /* fall through */
      }
      reject(
        new Error(
          `Cloud storage upload failed: HTTP ${xhr.status} ${xhr.statusText || ""}`.trim()
        )
      );
    };

    xhr.onerror = (): void => {
      reject(new Error("Network error while uploading to cloud storage"));
    };

    xhr.send(body);
  });
}

export async function uploadEncryptedBlob(
  ciphertext: Uint8Array,
  iv: Uint8Array,
  userId: string,
  itemId: string,
  onProgress?: GcsUploadProgressCallback
): Promise<string> {
  if (ciphertext.length === 0) {
    throw new Error("Ciphertext cannot be empty");
  }

  if (iv.length !== 12) {
    throw new Error(`Invalid IV length: expected 12 bytes, got ${iv.length}`);
  }

  const report = (phase: "presign" | "upload", percent: number): void => {
    onProgress?.({ phase, percent: Math.min(100, Math.max(0, percent)) });
  };

  const payload = {
    user_id: userId,
    item_id: itemId,
    ciphertext_b64: uint8ArrayToBase64(ciphertext),
    iv_b64: uint8ArrayToBase64(iv),
  };

  const uploadBody: string = JSON.stringify(payload);

  report("presign", 8);
  report("upload", 12);

  const result: { s3Key: string } = await postJsonWithUploadProgress(
    GCS_UPLOAD_API_URL,
    uploadBody,
    (loaded: number, total: number) => {
      const fraction: number = total > 0 ? loaded / total : 0;
      report("upload", 12 + Math.round(fraction * 88));
    }
  );

  report("upload", 100);

  return result.s3Key;
}

export async function downloadEncryptedBlob(
  s3Key: string,
  userId: string,
  itemId: string
): Promise<{ ciphertext: Uint8Array; iv: Uint8Array }> {
  void s3Key;
  if (!userId || !itemId) {
    throw new Error("User ID and item ID are required");
  }

  let response: Response;
  try {
    response = await fetch(GCS_READ_API_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: userId, item_id: itemId }),
    });
  } catch (error) {
    throw new Error(
      `Network error while downloading from cloud storage: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  if (!response.ok) {
    const statusCode: number = response.status;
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
      /* ignore */
    }
    throw new Error(
      `Cloud storage download failed: HTTP ${statusCode} ${detail}`.trim()
    );
  }

  let data: { ciphertext_b64: string; iv_b64: string };
  try {
    data = (await response.json()) as { ciphertext_b64: string; iv_b64: string };
  } catch (error) {
    throw new Error(
      `Failed to parse cloud download response: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  if (!data.ciphertext_b64 || !data.iv_b64) {
    throw new Error(
      "Invalid cloud download response: missing ciphertext_b64 or iv_b64"
    );
  }

  try {
    const ciphertext: Uint8Array = base64ToUint8Array(data.ciphertext_b64);
    const iv: Uint8Array = base64ToUint8Array(data.iv_b64);

    if (iv.length !== 12) {
      throw new Error(
        `Invalid IV length in cloud blob: expected 12 bytes, got ${iv.length}`
      );
    }

    return { ciphertext, iv };
  } catch (error) {
    throw new Error(
      `Failed to decode cloud blob: ${error instanceof Error ? error.message : String(error)}`
    );
  }
}

export type DeleteCloudOutcome = "deleted" | "not_found" | "skipped_no_gcs";

/**
 * Deletes the object at pbcs-gallery/{userId}/{itemId}.bin (s3Key is unused; path is deterministic).
 */
export async function deleteEncryptedBlob(
  _s3Key: string,
  userId: string,
  itemId: string
): Promise<DeleteCloudOutcome> {
  void _s3Key;
  if (!userId || !itemId) {
    throw new Error("User ID and item ID are required");
  }

  let deleteResponse: Response;
  try {
    deleteResponse = await fetch(GCS_DELETE_API_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: userId, item_id: itemId }),
    });
  } catch (error) {
    throw new Error(
      `Network error while deleting from cloud storage: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  let data: unknown;
  try {
    data = await deleteResponse.json();
  } catch {
    data = null;
  }

  if (!deleteResponse.ok) {
    const errObj: { error?: string; message?: string } =
      data !== null && typeof data === "object"
        ? (data as { error?: string; message?: string })
        : {};
    const detail: string =
      errObj.message || errObj.error || deleteResponse.statusText;
    throw new Error(
      `Cloud storage delete failed: HTTP ${deleteResponse.status} ${detail}`.trim()
    );
  }

  if (
    data !== null &&
    typeof data === "object" &&
    "ok" in data &&
    (data as { ok: unknown }).ok === true &&
    "outcome" in data
  ) {
    const o: unknown = (data as { outcome: unknown }).outcome;
    if (o === "deleted" || o === "not_found" || o === "skipped_no_gcs") {
      return o;
    }
  }

  throw new Error("Cloud storage delete: unexpected response");
}

export async function listUserS3Keys(userId: string): Promise<string[]> {
  void userId;
  return [];
}
