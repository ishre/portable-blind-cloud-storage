/**
 * Next.js API Route: S3 Pre-Signed URL Generation
 * 
 * Security: This route runs server-side only.
 * AWS credentials are NEVER exposed to the client.
 * 
 * Generates pre-signed URLs for S3 upload/download operations.
 */

import { NextRequest, NextResponse } from "next/server";
import {
  S3Client,
  PutObjectCommand,
  GetObjectCommand,
  DeleteObjectCommand,
} from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";

// Initialize S3 client (server-side only)
// Supports both S3_BUCKET_NAME and AWS_S3_BUCKET_NAME for flexibility
const s3Client: S3Client = new S3Client({
  region: process.env.AWS_REGION || "ap-south-1",
  credentials: {
    accessKeyId: process.env.AWS_ACCESS_KEY_ID || "",
    secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY || "",
  },
});

const BUCKET_NAME: string = process.env.S3_BUCKET_NAME || process.env.AWS_S3_BUCKET_NAME || "";

/**
 * Request body structure
 */
interface PresignRequest {
  user_id: string;
  item_id: string;
  operation: "upload" | "download";
}

/**
 * Response structure
 */
interface PresignResponse {
  url: string;
  s3Key: string;
}

/**
 * Generates S3 key path for an item
 * Format: pbcs-gallery/{userId}/{itemId}.bin
 */
function generateS3Key(userId: string, itemId: string): string {
  // Sanitize inputs to prevent path traversal
  const safeUserId: string = userId.replace(/[^a-zA-Z0-9_-]/g, "_");
  const safeItemId: string = itemId.replace(/[^a-zA-Z0-9_-]/g, "_");
  return `pbcs-gallery/${safeUserId}/${safeItemId}.bin`;
}

/**
 * POST /api/s3/presign
 * 
 * Generates pre-signed URL for S3 upload or download
 */
export async function POST(request: NextRequest): Promise<NextResponse> {
  try {
    // Validate environment variables
    if (!BUCKET_NAME) {
      return NextResponse.json(
        { error: "S3_BUCKET_NAME or AWS_S3_BUCKET_NAME not configured" },
        { status: 500 }
      );
    }

    if (!process.env.AWS_ACCESS_KEY_ID || !process.env.AWS_SECRET_ACCESS_KEY) {
      return NextResponse.json(
        { error: "AWS credentials not configured" },
        { status: 500 }
      );
    }

    // Parse request body
    let body: PresignRequest;
    try {
      body = await request.json();
    } catch (error) {
      return NextResponse.json(
        { error: "Invalid request body" },
        { status: 400 }
      );
    }

    // Validate request
    if (!body.user_id || !body.item_id || !body.operation) {
      return NextResponse.json(
        { error: "Missing required fields: user_id, item_id, operation" },
        { status: 400 }
      );
    }

    if (body.operation !== "upload" && body.operation !== "download" && body.operation !== "delete") {
      return NextResponse.json(
        { error: "Invalid operation: must be 'upload', 'download', or 'delete'" },
        { status: 400 }
      );
    }

    // Generate S3 key
    const s3Key: string = generateS3Key(body.user_id, body.item_id);

    // Generate pre-signed URL (valid for 1 hour)
    const expiresIn: number = 3600; // 1 hour in seconds

    let signedUrl: string;

    if (body.operation === "upload") {
      // Pre-signed URL for PUT operation (upload)
      const command: PutObjectCommand = new PutObjectCommand({
        Bucket: BUCKET_NAME,
        Key: s3Key,
        ContentType: "application/json",
      });

      signedUrl = await getSignedUrl(s3Client, command, { expiresIn });
    } else if (body.operation === "download") {
      // Pre-signed URL for GET operation (download)
      const command: GetObjectCommand = new GetObjectCommand({
        Bucket: BUCKET_NAME,
        Key: s3Key,
      });

      signedUrl = await getSignedUrl(s3Client, command, { expiresIn });
    } else {
      // Pre-signed URL for DELETE operation (delete)
      const command: DeleteObjectCommand = new DeleteObjectCommand({
        Bucket: BUCKET_NAME,
        Key: s3Key,
      });

      signedUrl = await getSignedUrl(s3Client, command, { expiresIn });
    }

    // Return response
    const response: PresignResponse = {
      url: signedUrl,
      s3Key: s3Key,
    };

    return NextResponse.json(response);
  } catch (error) {
    console.error("S3 presign error:", error);
    return NextResponse.json(
      {
        error: "Failed to generate pre-signed URL",
        message: error instanceof Error ? error.message : String(error),
      },
      { status: 500 }
    );
  }
}

/**
 * Handle OPTIONS for CORS
 */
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

