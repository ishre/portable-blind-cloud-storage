/**
 * Next.js API route: GCS v4 signed URLs for upload / download / delete.
 * Credentials come from GOOGLE_APPLICATION_CREDENTIALS (service account JSON path).
 */

import { NextRequest, NextResponse } from "next/server";
import {
  generateGcsObjectName,
  getGcsBucketName,
  getGcsStorage,
  isGcsCredentialsConfigured,
} from "@/lib/gcsServerHelpers";

export const runtime = "nodejs";

const EXPIRES_MS: number = 3600 * 1000;

interface PresignRequestBody {
  user_id?: unknown;
  item_id?: unknown;
  operation?: unknown;
}

interface PresignResponseBody {
  url: string;
  s3Key: string;
}

export async function POST(
  request: NextRequest
): Promise<NextResponse<PresignResponseBody | { error: string; message?: string }>> {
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

    let body: PresignRequestBody;
    try {
      body = (await request.json()) as PresignRequestBody;
    } catch {
      return NextResponse.json({ error: "Invalid request body" }, { status: 400 });
    }

    const userId: unknown = body.user_id;
    const itemId: unknown = body.item_id;
    const operation: unknown = body.operation;

    if (
      typeof userId !== "string" ||
      userId.trim().length === 0 ||
      typeof itemId !== "string" ||
      itemId.trim().length === 0 ||
      typeof operation !== "string"
    ) {
      return NextResponse.json(
        { error: "Missing required fields: user_id, item_id, operation" },
        { status: 400 }
      );
    }

    if (
      operation !== "upload" &&
      operation !== "download" &&
      operation !== "delete"
    ) {
      return NextResponse.json(
        {
          error:
            "Invalid operation: must be 'upload', 'download', or 'delete'",
        },
        { status: 400 }
      );
    }

    const objectName: string = generateGcsObjectName(userId, itemId);
    const storage = getGcsStorage();
    const file = storage.bucket(bucketName).file(objectName);

    const expires: Date = new Date(Date.now() + EXPIRES_MS);

    let signedUrl: string;

    if (operation === "upload") {
      const [url]: string[] = await file.getSignedUrl({
        version: "v4",
        action: "write",
        expires,
        contentType: "application/json",
      });
      signedUrl = url;
    } else if (operation === "download") {
      const [url]: string[] = await file.getSignedUrl({
        version: "v4",
        action: "read",
        expires,
      });
      signedUrl = url;
    } else {
      const [url]: string[] = await file.getSignedUrl({
        version: "v4",
        action: "delete",
        expires,
      });
      signedUrl = url;
    }

    const response: PresignResponseBody = {
      url: signedUrl,
      s3Key: objectName,
    };

    return NextResponse.json(response);
  } catch (error) {
    console.error("GCS presign error:", error);
    return NextResponse.json(
      {
        error: "Failed to generate signed URL",
        message: error instanceof Error ? error.message : String(error),
      },
      { status: 500 }
    );
  }
}

export async function OPTIONS(): Promise<NextResponse> {
  return new NextResponse(null, {
    status: 200,
    headers: {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
    },
  });
}
