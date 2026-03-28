/**
 * Shared GCS logic for Next.js API routes (Node only).
 */

import { Storage } from "@google-cloud/storage";

export function getGcsBucketName(): string {
  return process.env.GCS_BUCKET_NAME?.trim() || "";
}

export function isGcsCredentialsConfigured(): boolean {
  return Boolean(process.env.GOOGLE_APPLICATION_CREDENTIALS?.trim());
}

export function generateGcsObjectName(userId: string, itemId: string): string {
  const safeUserId: string = userId.replace(/[^a-zA-Z0-9_-]/g, "_");
  const safeItemId: string = itemId.replace(/[^a-zA-Z0-9_-]/g, "_");
  return `pbcs-gallery/${safeUserId}/${safeItemId}.bin`;
}

export function getGcsStorage(): Storage {
  return new Storage();
}
