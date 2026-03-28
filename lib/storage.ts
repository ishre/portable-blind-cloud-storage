/**
 * Encrypted gallery storage abstraction.
 * 
 * Uses IndexedDB for storage (supports large binary files).
 * Only ciphertext, IV, and non-secret metadata are stored.
 * Plaintext NEVER touches storage.
 */

import { uint8ArrayToBase64, base64ToUint8Array } from "./encoding";
import {
  openDatabase,
  getAllEncryptedItems as getAllFromIndexedDB,
  saveEncryptedItem as saveToIndexedDB,
  deleteEncryptedItem as deleteFromIndexedDB,
  clearAllEncryptedItems as clearAllFromIndexedDB,
} from "./indexeddb";

/**
 * Non-secret metadata for a gallery item.
 * This data is stored in plaintext (it's not sensitive).
 */
export interface GalleryItemMetadata {
  id: string;
  filename: string;
  type: string; // MIME type, e.g., "image/png", "text/plain"
  size: number; // Original file size in bytes
  createdAt: number; // Unix timestamp (milliseconds)
}

/**
 * Encrypted gallery item stored in IndexedDB.
 * Contains ciphertext, IV, non-secret metadata, and optional cloud backup object key.
 */
export interface EncryptedGalleryItem {
  metadata: GalleryItemMetadata;
  ciphertext_b64: string; // Base64-encoded ciphertext
  iv_b64: string; // Base64-encoded IV (12 bytes)
  s3Key?: string; // Optional GCS object name (legacy field name; IndexedDB shape unchanged)
}

/**
 * Retrieves all encrypted items from IndexedDB.
 * 
 * @returns Promise resolving to array of encrypted items (ciphertext only, no plaintext)
 * @throws Error if retrieval fails
 */
export async function getAllEncryptedItems(): Promise<EncryptedGalleryItem[]> {
  try {
    const items = await getAllFromIndexedDB();
    return items;
  } catch (error) {
    throw new Error(
      `Failed to retrieve gallery items: ${error instanceof Error ? error.message : String(error)}`
    );
  }
}

/**
 * Saves an encrypted item to IndexedDB.
 * 
 * @param item - Encrypted item (ciphertext + IV + metadata + optional s3Key)
 * @throws Error if save fails
 */
export async function saveEncryptedItem(item: EncryptedGalleryItem): Promise<void> {
  try {
    await saveToIndexedDB(item);
  } catch (error) {
    throw new Error(
      `Failed to save gallery item: ${error instanceof Error ? error.message : String(error)}`
    );
  }
}

/**
 * Deletes an encrypted item from IndexedDB.
 * 
 * @param itemId - ID of the item to delete
 * @throws Error if deletion fails
 */
export async function deleteEncryptedItem(itemId: string): Promise<void> {
  try {
    await deleteFromIndexedDB(itemId);
  } catch (error) {
    throw new Error(
      `Failed to delete gallery item: ${error instanceof Error ? error.message : String(error)}`
    );
  }
}

/**
 * Clears all encrypted items from IndexedDB.
 * 
 * @throws Error if clearing fails
 */
export async function clearAllEncryptedItems(): Promise<void> {
  try {
    await clearAllFromIndexedDB();
  } catch (error) {
    throw new Error(
      `Failed to clear gallery: ${error instanceof Error ? error.message : String(error)}`
    );
  }
}

/**
 * Converts encrypted item to storage format.
 * Helper function to create EncryptedGalleryItem from ciphertext and metadata.
 * 
 * @param metadata - Non-secret metadata
 * @param ciphertext - Encrypted data (Uint8Array)
 * @param iv - IV used for encryption (Uint8Array)
 * @param s3Key - Optional S3 key for backup
 * @returns EncryptedGalleryItem ready for storage
 */
export function createEncryptedItem(
  metadata: GalleryItemMetadata,
  ciphertext: Uint8Array,
  iv: Uint8Array,
  s3Key?: string
): EncryptedGalleryItem {
  return {
    metadata: metadata,
    ciphertext_b64: uint8ArrayToBase64(ciphertext),
    iv_b64: uint8ArrayToBase64(iv),
    s3Key: s3Key,
  };
}

/**
 * Converts stored encrypted item back to binary format.
 * Helper function to extract ciphertext and IV from storage format.
 * 
 * @param item - Encrypted item from storage
 * @returns Object with ciphertext and IV as Uint8Array
 * @throws Error if decoding fails
 */
export function extractEncryptedData(
  item: EncryptedGalleryItem
): { ciphertext: Uint8Array; iv: Uint8Array } {
  try {
    return {
      ciphertext: base64ToUint8Array(item.ciphertext_b64),
      iv: base64ToUint8Array(item.iv_b64),
    };
  } catch (error) {
    throw new Error(
      `Failed to extract encrypted data: ${error instanceof Error ? error.message : String(error)}`
    );
  }
}
