/**
 * AES-256-GCM encryption and decryption using WebCrypto API.
 * 
 * Security properties:
 * - Authenticated encryption (detects tampering)
 * - 12-byte IV (nonce) for each encryption
 * - Random IV generation (never reuse)
 * - Browser-native WebCrypto (no Node.js dependencies)
 */

const IV_LENGTH: number = 12; // 96 bits for GCM (NIST recommended)
const ALGORITHM: string = "AES-GCM";
const KEY_LENGTH: number = 256; // bits

/**
 * Web Crypto typings expect `BufferSource` (`ArrayBuffer` / views over `ArrayBuffer`).
 * `Uint8Array` is modeled as `Uint8Array<ArrayBufferLike>` in newer TypeScript DOM libs, which does not assign to `BufferSource`.
 */
function uint8ToBufferSource(view: Uint8Array): BufferSource {
  return view as unknown as BufferSource;
}

/**
 * Encrypts data using AES-256-GCM.
 * 
 * Protocol:
 * 1. Generate random 12-byte IV
 * 2. Import item_key as WebCrypto key
 * 3. Encrypt plaintext with IV
 * 4. Return ciphertext + IV (both as Uint8Array)
 * 
 * @param plaintext - Data to encrypt (Uint8Array)
 * @param itemKey - 32-byte key for this specific item (from HKDF)
 * @returns Object containing ciphertext and IV (both Uint8Array)
 * @throws Error if encryption fails or key is invalid
 */
export async function encrypt(
  plaintext: Uint8Array,
  itemKey: Uint8Array
): Promise<{ ciphertext: Uint8Array; iv: Uint8Array }> {
  if (itemKey.length !== 32) {
    throw new Error(
      `Invalid item key length: expected 32 bytes, got ${itemKey.length}`
    );
  }

  // Step 1: Generate random 12-byte IV (never reuse)
  const iv: Uint8Array = crypto.getRandomValues(new Uint8Array(IV_LENGTH));

  if (iv.length !== IV_LENGTH) {
    throw new Error(
      `IV generation failed: expected ${IV_LENGTH} bytes, got ${iv.length}`
    );
  }

  // Step 2: Import the key for WebCrypto
  let cryptoKey: CryptoKey;
  try {
    cryptoKey = await crypto.subtle.importKey(
      "raw",
      uint8ToBufferSource(itemKey),
      { name: ALGORITHM, length: KEY_LENGTH },
      false, // not extractable
      ["encrypt"]
    );
  } catch (error) {
    throw new Error(
      `Failed to import encryption key: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  // Step 3: Encrypt with AES-256-GCM
  let ciphertext: ArrayBuffer;
  try {
    ciphertext = await crypto.subtle.encrypt(
      {
        name: ALGORITHM,
        iv: uint8ToBufferSource(iv),
        tagLength: 128, // 128-bit authentication tag (standard for GCM)
      },
      cryptoKey,
      uint8ToBufferSource(plaintext)
    );
  } catch (error) {
    throw new Error(
      `Encryption failed: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  return {
    ciphertext: new Uint8Array(ciphertext),
    iv: iv,
  };
}

/**
 * Decrypts data using AES-256-GCM.
 * 
 * Protocol:
 * 1. Import item_key as WebCrypto key
 * 2. Decrypt ciphertext with IV
 * 3. Verify authentication tag (GCM provides integrity)
 * 4. Return plaintext
 * 
 * @param ciphertext - Encrypted data (Uint8Array)
 * @param iv - 12-byte IV used during encryption
 * @param itemKey - 32-byte key for this specific item (from HKDF)
 * @returns Decrypted plaintext (Uint8Array)
 * @throws Error if decryption fails, authentication fails, or key is wrong
 */
export async function decrypt(
  ciphertext: Uint8Array,
  iv: Uint8Array,
  itemKey: Uint8Array
): Promise<Uint8Array> {
  if (itemKey.length !== 32) {
    throw new Error(
      `Invalid item key length: expected 32 bytes, got ${itemKey.length}`
    );
  }

  if (iv.length !== IV_LENGTH) {
    throw new Error(
      `Invalid IV length: expected ${IV_LENGTH} bytes, got ${iv.length}`
    );
  }

  if (ciphertext.length === 0) {
    throw new Error("Ciphertext cannot be empty");
  }

  // Step 1: Import the key for WebCrypto
  let cryptoKey: CryptoKey;
  try {
    cryptoKey = await crypto.subtle.importKey(
      "raw",
      uint8ToBufferSource(itemKey),
      { name: ALGORITHM, length: KEY_LENGTH },
      false, // not extractable
      ["decrypt"]
    );
  } catch (error) {
    throw new Error(
      `Failed to import decryption key: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  // Step 2: Decrypt with AES-256-GCM (includes authentication tag verification)
  let plaintext: ArrayBuffer;
  try {
    plaintext = await crypto.subtle.decrypt(
      {
        name: ALGORITHM,
        iv: uint8ToBufferSource(iv),
        tagLength: 128, // 128-bit authentication tag
      },
      cryptoKey,
      uint8ToBufferSource(ciphertext)
    );
  } catch (error) {
    // This will throw if:
    // - Wrong key (authentication tag mismatch)
    // - Corrupted ciphertext
    // - Wrong IV
    throw new Error(
      `Decryption failed: ${error instanceof Error ? error.message : String(error)}. This usually means the key is incorrect or the data is corrupted.`
    );
  }

  return new Uint8Array(plaintext);
}

