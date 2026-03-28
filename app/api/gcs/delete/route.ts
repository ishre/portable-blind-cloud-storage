/**
 * Server-side GCS delete by user_id + item_id (same object path as upload).
 */

import { NextRequest, NextResponse } from "next/server";
import {
  generateGcsObjectName,
  getGcsBucketName,
  getGcsStorage,
  isGcsCredentialsConfigured,
} from "@/lib/gcsServerHelpers";

export const runtime = "nodejs";

interface DeleteBody {
  user_id?: unknown;
  item_id?: unknown;
}

type DeleteOutcomeJson =
  | { ok: true; outcome: "deleted" | "not_found" | "skipped_no_gcs" }
  | { ok: false; error: string; message?: string };

export async function POST(
  request: NextRequest
): Promise<NextResponse<DeleteOutcomeJson>> {
  try {
    const bucketName: string = getGcsBucketName();
    if (!bucketName || !isGcsCredentialsConfigured()) {
      return NextResponse.json({
        ok: true,
        outcome: "skipped_no_gcs",
      });
    }

    let body: DeleteBody;
    try {
      body = (await request.json()) as DeleteBody;
    } catch {
      return NextResponse.json(
        { ok: false, error: "Invalid request body" },
        { status: 400 }
      );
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
        { ok: false, error: "Missing required fields: user_id, item_id" },
        { status: 400 }
      );
    }

    const objectName: string = generateGcsObjectName(userId, itemId);
    const file = getGcsStorage().bucket(bucketName).file(objectName);

    const [exists]: boolean[] = await file.exists();
    if (!exists) {
      return NextResponse.json({ ok: true, outcome: "not_found" });
    }

    await file.delete();

    return NextResponse.json({ ok: true, outcome: "deleted" });
  } catch (error) {
    console.error("GCS delete error:", error);
    return NextResponse.json(
      {
        ok: false,
        error: "Failed to delete from GCS",
        message: error instanceof Error ? error.message : String(error),
      },
      { status: 500 }
    );
  }
}
