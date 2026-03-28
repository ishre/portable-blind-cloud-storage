/**
 * Server-side GCS upload: browser POSTs here (same origin), Node writes to the bucket.
 * Avoids browser → storage.googleapis.com CORS / XHR issues.
 */

import { NextRequest, NextResponse } from "next/server";
import {
  generateGcsObjectName,
  getGcsBucketName,
  getGcsStorage,
  isGcsCredentialsConfigured,
} from "@/lib/gcsServerHelpers";

export const runtime = "nodejs";

interface UploadBody {
  user_id?: unknown;
  item_id?: unknown;
  ciphertext_b64?: unknown;
  iv_b64?: unknown;
}

interface UploadResponseBody {
  s3Key: string;
}

export async function POST(
  request: NextRequest
): Promise<NextResponse<UploadResponseBody | { error: string; message?: string }>> {
  try {
    const bucketName: string = getGcsBucketName();
    if (!bucketName) {
      return NextResponse.json(
        { error: "GCS_BUCKET_NAME is not configured" },
        { status: 500 }
      );
    }

    if (!isGcsCredentialsConfigured()) {
      return NextResponse.json(
        {
          error:
            "GOOGLE_APPLICATION_CREDENTIALS is not set (path to service account JSON)",
        },
        { status: 500 }
      );
    }

    let body: UploadBody;
    try {
      body = (await request.json()) as UploadBody;
    } catch {
      return NextResponse.json({ error: "Invalid request body" }, { status: 400 });
    }

    const userId: unknown = body.user_id;
    const itemId: unknown = body.item_id;
    const ciphertextB64: unknown = body.ciphertext_b64;
    const ivB64: unknown = body.iv_b64;

    if (
      typeof userId !== "string" ||
      userId.trim().length === 0 ||
      typeof itemId !== "string" ||
      itemId.trim().length === 0 ||
      typeof ciphertextB64 !== "string" ||
      ciphertextB64.length === 0 ||
      typeof ivB64 !== "string" ||
      ivB64.length === 0
    ) {
      return NextResponse.json(
        {
          error:
            "Missing required fields: user_id, item_id, ciphertext_b64, iv_b64",
        },
        { status: 400 }
      );
    }

    const objectName: string = generateGcsObjectName(userId, itemId);
    const storage = getGcsStorage();
    const file = storage.bucket(bucketName).file(objectName);

    const storedJson: string = JSON.stringify({
      ciphertext_b64: ciphertextB64,
      iv_b64: ivB64,
    });

    await file.save(storedJson, {
      contentType: "application/json",
      resumable: false,
      metadata: {
        contentType: "application/json",
      },
    });

    const response: UploadResponseBody = { s3Key: objectName };
    return NextResponse.json(response);
  } catch (error) {
    console.error("GCS upload error:", error);
    return NextResponse.json(
      {
        error: "Failed to upload to GCS",
        message: error instanceof Error ? error.message : String(error),
      },
      { status: 500 }
    );
  }
}
