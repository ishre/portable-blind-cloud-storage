/**
 * Cryptographic operations for IBOPRF-based password storage.
 * All operations use Ristretto255 group and are browser-safe.
 */

import { ristretto255 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { bytesToNumberLE, numberToBytesLE } from "@noble/curves/utils.js";

/**
 * Hash password to a scalar using SHA-256.
 * Password is first hashed, then converted to a scalar in the Ristretto255 scalar field.
 * @param password - Plaintext password string
 * @returns Scalar as Uint8Array (32 bytes)
 */
export function passwordToScalar(password: string): Uint8Array {
  const passwordBytes: Uint8Array = new TextEncoder().encode(password);
  const hash: Uint8Array = sha256(passwordBytes);
  
  // Hash to scalar: reduce hash modulo curve order
  // We use the hash directly as a scalar (mod order)
  const hashBigInt: bigint = bytesToNumberLE(hash);
  const scalar: bigint = hashBigInt % ristretto255.Point.Fn.ORDER;
  
  // Convert scalar to bytes (32 bytes)
  return numberToBytesLE(scalar, 32);
}

/**
 * Blinds a password by multiplying the password-derived point by a random scalar.
 * 
 * Protocol:
 * 1. Hash password to scalar
 * 2. Convert scalar to Ristretto point: H(password) * G
 * 3. Generate random blinding scalar r
 * 4. Compute blinded point: H(password) * G * r
 * 5. Serialize as compressed Ristretto point (32 bytes)
 * 
 * @param password - Plaintext password string
 * @returns Object containing blinded point (as bytes) and blinding scalar r (as bytes)
 */
export function blindPassword(password: string): { blinded: Uint8Array; r: Uint8Array } {
  // Step 1: Hash password to scalar
  const passwordScalarBytes: Uint8Array = passwordToScalar(password);
  const passwordScalar: bigint = bytesToNumberLE(passwordScalarBytes);
  
  // Step 2: Convert scalar to Ristretto point: H(password) * G
  const passwordPoint = ristretto255.Point.BASE.multiply(passwordScalar);
  
  // Step 3: Generate random blinding scalar r (32 random bytes, reduced mod order)
  const rBytes: Uint8Array = randomBytes(32);
  const rBigInt: bigint = bytesToNumberLE(rBytes);
  const r: bigint = rBigInt % ristretto255.Point.Fn.ORDER;
  const rBytesFinal: Uint8Array = numberToBytesLE(r, 32);
  
  // Step 4: Compute blinded point: H(password) * G * r
  const blindedPoint = passwordPoint.multiply(r);
  
  // Step 5: Serialize as compressed Ristretto point (32 bytes)
  const blindedBytes: Uint8Array = blindedPoint.toBytes();
  
  if (blindedBytes.length !== 32) {
    throw new Error(`Blinded point serialization failed: expected 32 bytes, got ${blindedBytes.length}`);
  }
  
  return {
    blinded: blindedBytes,
    r: rBytesFinal,
  };
}

/**
 * Unblinds the server's evaluated response by multiplying by r⁻¹.
 * 
 * Protocol:
 * 1. Deserialize evaluated point from server
 * 2. Compute modular inverse of r: r⁻¹ mod q
 * 3. Multiply evaluated point by r⁻¹: evaluated * r⁻¹
 * 4. Serialize unblinded point (32 bytes)
 * 
 * @param evaluatedPointBytes - Compressed Ristretto point from server (32 bytes)
 * @param rBytes - Blinding scalar r used during blinding (32 bytes)
 * @returns Unblinded point as Uint8Array (32 bytes)
 * @throws Error if deserialization fails or point is invalid
 */
export function unblind(
  evaluatedPointBytes: Uint8Array,
  rBytes: Uint8Array
): Uint8Array {
  if (evaluatedPointBytes.length !== 32) {
    throw new Error(
      `Invalid evaluated point length: expected 32 bytes, got ${evaluatedPointBytes.length}`
    );
  }
  
  if (rBytes.length !== 32) {
    throw new Error(
      `Invalid blinding scalar length: expected 32 bytes, got ${rBytes.length}`
    );
  }
  
  // Step 1: Deserialize evaluated point from server (compressed format, 32 bytes)
  let evaluatedPoint: InstanceType<typeof ristretto255.Point>;
  try {
    evaluatedPoint = ristretto255.Point.fromBytes(evaluatedPointBytes);
  } catch (error) {
    throw new Error(
      `Failed to deserialize evaluated point: ${error instanceof Error ? error.message : String(error)}`
    );
  }
  
  // Step 2: Convert r to scalar and compute modular inverse
  const r: bigint = bytesToNumberLE(rBytes);
  const rInv: bigint = modInverse(r, ristretto255.Point.Fn.ORDER);
  
  // Step 3: Multiply evaluated point by r⁻¹
  const unblindedPoint = evaluatedPoint.multiply(rInv);
  
  // Step 4: Serialize unblinded point (32 bytes)
  const unblindedBytes: Uint8Array = unblindedPoint.toBytes();
  
  if (unblindedBytes.length !== 32) {
    throw new Error(
      `Unblinded point serialization failed: expected 32 bytes, got ${unblindedBytes.length}`
    );
  }
  
  return unblindedBytes;
}

/**
 * Computes modular inverse using extended Euclidean algorithm.
 * Computes a⁻¹ mod m where gcd(a, m) = 1.
 * 
 * @param a - The number to invert
 * @param m - The modulus
 * @returns Modular inverse a⁻¹ mod m
 * @throws Error if modular inverse does not exist
 */
function modInverse(a: bigint, m: bigint): bigint {
  if (a < 0n || a >= m) {
    a = ((a % m) + m) % m;
  }
  
  // Extended Euclidean algorithm
  let [oldR, r]: [bigint, bigint] = [a, m];
  let [oldS, s]: [bigint, bigint] = [1n, 0n];
  
  while (r !== 0n) {
    const quotient: bigint = oldR / r;
    [oldR, r] = [r, oldR - quotient * r];
    [oldS, s] = [s, oldS - quotient * s];
  }
  
  if (oldR > 1n) {
    throw new Error("Modular inverse does not exist");
  }
  
  return ((oldS % m) + m) % m;
}

/**
 * Derives the final 256-bit symmetric key from the unblinded point.
 * 
 * Protocol:
 * Final key = SHA-256(unblinded_point_bytes)
 * 
 * This ensures:
 * - Same password + same user_id => same key (deterministic)
 * - Wrong password => different key (unrecoverable)
 * - Key is exactly 32 bytes (256 bits)
 * 
 * @param unblindedPointBytes - Unblinded Ristretto point (32 bytes)
 * @returns Final symmetric key as Uint8Array (32 bytes)
 */
export function deriveFinalKey(unblindedPointBytes: Uint8Array): Uint8Array {
  if (unblindedPointBytes.length !== 32) {
    throw new Error(
      `Invalid unblinded point length: expected 32 bytes, got ${unblindedPointBytes.length}`
    );
  }
  
  // Final key = SHA-256(unblinded_point_bytes)
  const finalKey: Uint8Array = sha256(unblindedPointBytes);
  
  if (finalKey.length !== 32) {
    throw new Error(
      `SHA-256 output length mismatch: expected 32 bytes, got ${finalKey.length}`
    );
  }
  
  return finalKey;
}
