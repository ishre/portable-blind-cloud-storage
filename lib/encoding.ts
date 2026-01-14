/**
 * Browser-safe encoding utilities for Uint8Array <-> base64 conversion.
 * No Node.js dependencies - works in browser only.
 */

/**
 * Converts a Uint8Array to a base64 string.
 * @param bytes - The bytes to encode
 * @returns Base64-encoded string
 */
export function uint8ArrayToBase64(bytes: Uint8Array): string {
  let binary: string = "";
  for (let i: number = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/**
 * Converts a base64 string to a Uint8Array.
 * @param base64 - The base64 string to decode
 * @returns Decoded bytes as Uint8Array
 * @throws Error if base64 string is invalid
 */
export function base64ToUint8Array(base64: string): Uint8Array {
  try {
    const binary: string = atob(base64);
    const bytes: Uint8Array = new Uint8Array(binary.length);
    for (let i: number = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch (error) {
    throw new Error(`Invalid base64 string: ${error instanceof Error ? error.message : String(error)}`);
  }
}

