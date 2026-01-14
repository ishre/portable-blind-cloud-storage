/**
 * Key Derivation Function (HKDF) for per-item key derivation.
 * 
 * Security: NEVER use the master key directly to encrypt items.
 * Each gallery item gets its own unique key derived via HKDF.
 * 
 * Protocol: item_key = HKDF(master_key, item_id)
 */

import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";

/**
 * Derives a unique 32-byte key for a specific gallery item.
 * 
 * Uses HKDF-SHA256 with:
 * - Input key material (IKM): master_key (32 bytes)
 * - Salt: empty (not needed for our use case)
 * - Info: item_id (unique identifier for the item)
 * - Output length: 32 bytes (256 bits)
 * 
 * @param masterKey - The 32-byte master key from IBOPRF (never use directly)
 * @param itemId - Unique identifier for the gallery item (string)
 * @returns 32-byte derived key for this specific item
 * @throws Error if masterKey is not 32 bytes or itemId is empty
 */
export function deriveItemKey(
  masterKey: Uint8Array,
  itemId: string
): Uint8Array {
  if (masterKey.length !== 32) {
    throw new Error(
      `Invalid master key length: expected 32 bytes, got ${masterKey.length}`
    );
  }

  if (!itemId || itemId.trim().length === 0) {
    throw new Error("Item ID cannot be empty");
  }

  // HKDF-SHA256: Extract and Expand
  // Salt: empty (not required for our security model)
  // Info: item_id as UTF-8 bytes (provides domain separation)
  // Output: 32 bytes (256 bits)
  const itemIdBytes: Uint8Array = new TextEncoder().encode(itemId);
  
  const derivedKey: Uint8Array = hkdf(sha256, masterKey, undefined, itemIdBytes, 32);

  if (derivedKey.length !== 32) {
    throw new Error(
      `HKDF output length mismatch: expected 32 bytes, got ${derivedKey.length}`
    );
  }

  return derivedKey;
}

