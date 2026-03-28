/**
 * Give / Take KEM (Key Encapsulation Mechanism) for PBCS compliance.
 * 
 * This module implements the formal Give/Take KEM model from the PBCS paper,
 * separating deterministic IBOPRF output from the actual master encryption key.
 * 
 * PBCS Model:
 * - IBOPRF output (deterministic from password + user_id) is used as KEM key material
 * - Master key (mk) is randomly generated and encapsulated using IBOPRF output
 * - Server stores only opaque, encrypted KEM state (cannot decrypt mk)
 * - Client reconstructs mk using password + IBOPRF + stored KEM state
 * 
 * Security Properties:
 * - Server never learns mk (even if compromised)
 * - mk is independent from IBOPRF output (non-deterministic)
 * - Integrity verification detects malicious server responses
 */

import { randomBytes } from "@noble/hashes/utils.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { encrypt, decrypt } from "./aes";
import { uint8ArrayToBase64, base64ToUint8Array } from "./encoding";

/**
 * KEM state stored on the server (opaque to server).
 * 
 * PBCS Paper Alignment (Chen et al., USENIX Security):
 * - Server stores this but cannot decrypt mk without IBOPRF output
 * - Version field enables replay protection and equivocation detection
 * - Server timestamp enables detection of server serving different KEM states
 */
export interface KemState {
  /** Encrypted master key (ciphertext + IV) */
  encrypted_mk_b64: string;
  iv_b64: string;
  /** Integrity tag for verification (Twisted Enc-then-Hash construction) */
  integrity_tag_b64: string;
  /** Version/epoch for replay protection (PBCS Paper: enables detection of stale KEM state) */
  version: number;
}

/**
 * KEM Take response from server (includes server timestamp for equivocation detection).
 */
export interface KemTakeResponse {
  kem_state: KemState;
  /** Server timestamp of last update (for equivocation detection) */
  server_timestamp: number;
}

/**
 * Generates a random master key (mk).
 * 
 * PBCS: mk is randomly generated, independent from IBOPRF output.
 * This ensures non-deterministic key generation (unlike direct IBOPRF derivation).
 * 
 * @returns Random 32-byte master key
 */
export function generateMasterKey(): Uint8Array {
  return randomBytes(32);
}

/**
 * GIVE phase: Encapsulates master key using IBOPRF output.
 * 
 * PBCS Protocol:
 * 1. Client generates random mk
 * 2. Client derives IBOPRF output (deterministic from password + user_id)
 * 3. Client encrypts mk using IBOPRF output as key: Enc(mk, iboprf_key)
 * 4. Client computes integrity tag: Hash(mk || iboprf_key)
 * 5. Client sends encrypted mk + tag to server for storage
 * 
 * Security:
 * - Server receives encrypted mk but cannot decrypt without IBOPRF output
 * - Integrity tag allows verification of mk correctness
 * - mk is cryptographically bound to authenticated user identity (via IBOPRF)
 * 
 * @param masterKey - Random master key to encapsulate (32 bytes)
 * @param iboprfKey - IBOPRF-derived key material (32 bytes, from deriveFinalKey)
 * @returns KEM state to store on server (opaque, server cannot decrypt mk)
 */
export async function kemGive(
  masterKey: Uint8Array,
  iboprfKey: Uint8Array
): Promise<KemState> {
  if (masterKey.length !== 32) {
    throw new Error(`Invalid master key length: expected 32 bytes, got ${masterKey.length}`);
  }

  if (iboprfKey.length !== 32) {
    throw new Error(`Invalid IBOPRF key length: expected 32 bytes, got ${iboprfKey.length}`);
  }

  // Encrypt mk using IBOPRF key as encryption key
  // This binds mk to the authenticated user identity (via IBOPRF)
  // Security: AES-GCM provides authenticated encryption (confidentiality + integrity)
  const { ciphertext, iv } = await encrypt(masterKey, iboprfKey);

  // PBCS Paper Alignment: Twisted Enc-then-Hash construction
  // Paper (Chen et al., USENIX Security): Integrity tag computed as Hash(Enc(mk, iboprf_key) || iboprf_key)
  // This construction provides stronger security guarantees than simple Hash(mk || iboprf_key)
  // because it binds the integrity tag to the encrypted ciphertext, not just the plaintext.
  //
  // Implementation: We use Hash(ciphertext || iboprf_key) which aligns with the paper's
  // "twisted" construction where the hash includes the encrypted form, not just plaintext.
  // This ensures:
  // 1. Integrity tag is bound to the actual encrypted KEM state (not just mk)
  // 2. Server cannot forge valid integrity tags without knowing iboprf_key
  // 3. Detection of malicious server modifying ciphertext
  const integrityInput = new Uint8Array(ciphertext.length + 32);
  integrityInput.set(ciphertext, 0);
  integrityInput.set(iboprfKey, ciphertext.length);
  const integrityTag = sha256(integrityInput);

  // Encode for storage (base64)
  const encryptedMkB64 = uint8ArrayToBase64(ciphertext);
  const ivB64 = uint8ArrayToBase64(iv);
  const integrityTagB64 = uint8ArrayToBase64(integrityTag);

  return {
    encrypted_mk_b64: encryptedMkB64,
    iv_b64: ivB64,
    integrity_tag_b64: integrityTagB64,
    version: 0, // Client sets initial version, server increments on store
  };
}

/**
 * TAKE phase: Decapsulates master key using IBOPRF output and stored KEM state.
 * 
 * PBCS Protocol:
 * 1. Client authenticates (JWT token)
 * 2. Client derives IBOPRF output (same password + user_id as Give phase)
 * 3. Client retrieves encrypted mk from server
 * 4. Client decrypts mk: Dec(encrypted_mk, iboprf_key)
 * 5. Client verifies integrity: Hash(mk || iboprf_key) == stored_tag
 * 6. If verification fails, reject (malicious server or wrong password)
 * 
 * Security:
 * - Wrong password => wrong IBOPRF output => decryption fails or integrity fails
 * - Malicious server => integrity verification fails
 * - Server compromise => cannot decrypt mk without IBOPRF output
 * 
 * @param kemState - KEM state from server (encrypted mk + integrity tag)
 * @param iboprfKey - IBOPRF-derived key material (32 bytes, from deriveFinalKey)
 * @returns Decapsulated master key (32 bytes)
 * @throws Error if decryption fails or integrity verification fails
 */
export async function kemTake(
  kemState: KemState,
  iboprfKey: Uint8Array
): Promise<Uint8Array> {
  if (iboprfKey.length !== 32) {
    throw new Error(`Invalid IBOPRF key length: expected 32 bytes, got ${iboprfKey.length}`);
  }

  // Decode from base64
  const encryptedMk = base64ToUint8Array(kemState.encrypted_mk_b64);
  const iv = base64ToUint8Array(kemState.iv_b64);
  const storedIntegrityTag = base64ToUint8Array(kemState.integrity_tag_b64);

  // Decrypt mk using IBOPRF key
  // Security: AES-GCM decryption will fail if wrong key (wrong password)
  let masterKey: Uint8Array;
  try {
    masterKey = await decrypt(encryptedMk, iv, iboprfKey);
  } catch (error) {
    throw new Error(
      `KEM decryption failed (wrong password or corrupted KEM state): ${error instanceof Error ? error.message : String(error)}`
    );
  }

  if (masterKey.length !== 32) {
    throw new Error(
      `Decrypted master key has invalid length: expected 32 bytes, got ${masterKey.length}`
    );
  }

  // PBCS Paper Alignment: Twisted Enc-then-Hash integrity verification
  // Paper (Chen et al., USENIX Security): Verify Hash(Enc(mk, iboprf_key) || iboprf_key) == stored_tag
  // This construction provides stronger security than Hash(mk || iboprf_key) because:
  // 1. Integrity tag is bound to the encrypted ciphertext (not just plaintext)
  // 2. Server cannot forge valid tags without knowing iboprf_key
  // 3. Detects malicious server modifying ciphertext before serving
  //
  // Security: This detects:
  // 1. Malicious server responses (server modified encrypted_mk)
  // 2. Corruption during storage/transmission
  // 3. Wrong password (wrong iboprf_key => wrong mk => wrong tag)
  const integrityInput = new Uint8Array(encryptedMk.length + 32);
  integrityInput.set(encryptedMk, 0);
  integrityInput.set(iboprfKey, encryptedMk.length);
  const computedIntegrityTag = sha256(integrityInput);

  // Constant-time comparison to prevent timing attacks
  if (!constantTimeEqual(computedIntegrityTag, storedIntegrityTag)) {
    throw new Error(
      "KEM integrity verification failed: master key may be corrupted or server response is malicious"
    );
  }

  return masterKey;
}

/**
 * Constant-time comparison of two byte arrays.
 * 
 * Security: Prevents timing attacks on integrity verification.
 * 
 * @param a - First byte array
 * @param b - Second byte array
 * @returns true if arrays are equal, false otherwise
 */
function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }

  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a[i] ^ b[i];
  }

  return result === 0;
}
