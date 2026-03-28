/**
 * Server-side GCS read: returns encrypted JSON blob (same shape as stored object).
 */

import { NextRequest, NextResponse } from "next/server";
import {
  generateGcsObjectName,
  getGcsBucketName,
  getGcsStorage,
  isGcsCredentialsConfigured,
} from "@/lib/gcsServerHelpers";

export const runtime = "nodejs";

interface ReadBody {
  user_id?: unknown;
  item_id?: unknown;
}

export async function POST(request: NextRequest): Promise<NextResponse> {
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

    let body: ReadBody;
    try {
      body = (await request.json()) as ReadBody;
    } catch {
      return NextResponse.json({ error: "Invalid request body" }, { status: 400 });
    }

    const userId: unknown = body.user_id;
    const itemId: unknown = body.item_id;

    if (
      typeof userId !== "string" ||
      userId.trim().length === 0 ||
      typeof itemId !== "string" ||
      itemId.trim().length === 0
    ) {
      return NextResponse.json(
        { error: "Missing required fields: user_id, item_id" },
        { status: 400 }
      );
    }

    const objectName: string = generateGcsObjectName(userId, itemId);
    const file = getGcsStorage().bucket(bucketName).file(objectName);

    const [exists]: boolean[] = await file.exists();
    if (!exists) {
      return NextResponse.json({ error: "Object not found" }, { status: 404 });
    }

    const [buf]: Buffer[] = await file.download();
    const text: string = buf.toString("utf8");
    let parsed: { ciphertext_b64?: string; iv_b64?: string };
    try {
      parsed = JSON.parse(text) as { ciphertext_b64?: string; iv_b64?: string };
    } catch {
      return NextResponse.json(
        { error: "Invalid object format in bucket" },
        { status: 500 }
      );
    }

    if (!parsed.ciphertext_b64 || !parsed.iv_b64) {
      return NextResponse.json(
        { error: "Object missing ciphertext or iv" },
        { status: 500 }
      );
    }

    return NextResponse.json({
      ciphertext_b64: parsed.ciphertext_b64,
      iv_b64: parsed.iv_b64,
    });
  } catch (error) {
    console.error("GCS read error:", error);
    return NextResponse.json(
      {
        error: "Failed to read from GCS",
        message: error instanceof Error ? error.message : String(error),
      },
      { status: 500 }
    );
  }
}
