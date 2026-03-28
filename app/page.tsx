"use client";

import { useState, useRef, useEffect } from "react";
import { blindPassword, unblind, deriveFinalKey } from "@/lib/crypto";
import { callKeyServer } from "@/lib/keyServer";
import { deriveItemKey } from "@/lib/kdf";
import { generateMasterKey, kemGive, kemTake } from "@/lib/kem";
import {
  kemGive as storeKemState,
  kemTake as retrieveKemState,
  resetKemStateOnServer,
} from "@/lib/kemServer";
import { encrypt, decrypt } from "@/lib/aes";
import {
  getAllEncryptedItems,
  saveEncryptedItem,
  deleteEncryptedItem,
  createEncryptedItem,
  extractEncryptedData,
  clearAllEncryptedItems,
  type EncryptedGalleryItem,
  type GalleryItemMetadata,
} from "@/lib/storage";
import { uploadEncryptedBlob, downloadEncryptedBlob, deleteEncryptedBlob } from "@/lib/gcs";
import { uint8ArrayToBase64 } from "@/lib/encoding";
import { fetchJwtToken, getUserIdFromToken } from "@/lib/auth";
import {
  CloudBackupToast,
  type CloudBackupPhase,
} from "@/components/CloudBackupToast";
import {
  Cloud,
  FileText,
  Image as ImageIcon,
  Loader2,
  Lock,
  Shield,
  Trash2,
  Upload,
} from "lucide-react";

/** Must match the identity your JWT is minted for (replace with real auth in production). */
const DEV_USER_ID: string = "shreyash_123";

type AppState = "LOCKED" | "UNLOCKED" | "ERROR";

type LockScreenBusy = null | "unlock" | "reset";

interface CloudToastState {
  open: boolean;
  fileLabel: string;
  progress: number;
  phase: CloudBackupPhase;
  errorText?: string;
}

interface DecryptedItem {
  metadata: GalleryItemMetadata;
  data: Uint8Array; // Decrypted file data
  dataUrl?: string; // For images: data URL for preview
}

export default function Page() {
  // Authentication state
  // Security: user_id is NO LONGER client-controlled. Identity comes from JWT token.
  // For development: Using a hardcoded user_id to generate JWT token.
  // In production: JWT token should come from authentication service (OAuth, etc.)
  const [appState, setAppState] = useState<AppState>("LOCKED");
  const [password, setPassword] = useState<string>("");
  const [jwtToken, setJwtToken] = useState<string | null>(null);
  const [authenticatedUserId, setAuthenticatedUserId] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string>("");
  const [masterKey, setMasterKey] = useState<Uint8Array | null>(null);
  const [passwordVerified, setPasswordVerified] = useState<boolean>(false);

  // Gallery state
  const [encryptedItems, setEncryptedItems] = useState<EncryptedGalleryItem[]>([]);
  const [decryptedItems, setDecryptedItems] = useState<Map<string, DecryptedItem>>(new Map());
  const [uploading, setUploading] = useState<boolean>(false);
  const [lockScreenBusy, setLockScreenBusy] = useState<LockScreenBusy>(null);
  const [infoMessage, setInfoMessage] = useState<string>("");
  const [cloudToast, setCloudToast] = useState<CloudToastState | null>(null);
  const [uploadDragActive, setUploadDragActive] = useState<boolean>(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const uploadDragDepthRef = useRef<number>(0);

  useEffect(() => {
    if (!cloudToast?.open || cloudToast.phase !== "success") {
      return;
    }
    const id: number = window.setTimeout(() => {
      setCloudToast(null);
    }, 4500);
    return () => window.clearTimeout(id);
  }, [cloudToast?.open, cloudToast?.phase]);

  /**
   * Derives the master key using Give/Take KEM (PBCS-compliant).
   * 
   * PBCS Protocol:
   * - GIVE phase (first time): Generate random mk, encapsulate using IBOPRF output, store on server
   * - TAKE phase (subsequent): Retrieve KEM state, decapsulate mk using IBOPRF output, verify integrity
   * 
   * Security:
   * - mk is randomly generated (non-deterministic)
   * - mk is cryptographically bound to authenticated user identity (via IBOPRF)
   * - Server never learns mk (stores only encrypted form)
   * - Integrity verification detects malicious server responses
   * 
   * @param pwd - User password
   * @param token - JWT authentication token
   * @returns Master key (mk) - 32 bytes
   */
  async function deriveMasterKey(
    pwd: string,
    token: string,
    userId: string | null
  ): Promise<Uint8Array> {
    if (!pwd || pwd.trim().length === 0) {
      throw new Error("Password cannot be empty");
    }

    if (!token || token.trim().length === 0) {
      throw new Error("JWT token cannot be empty");
    }

    // Step 1: Derive IBOPRF output (deterministic from password + authenticated user_id)
    // This is the key material for KEM encapsulation/decapsulation
    const { blinded, r } = blindPassword(pwd);
    const evaluated = await callKeyServer(token, blinded);
    const unblinded = unblind(evaluated, r);
    const iboprfKey = deriveFinalKey(unblinded);

    // Step 2: Try to retrieve existing KEM state (TAKE phase)
    // If KEM state exists, decapsulate mk
    // If not found, generate new mk and encapsulate (GIVE phase)
    try {
      const kemResponse = await retrieveKemState(token);
      
      // PBCS Paper Alignment: Malicious Server Detection
      // Store server timestamp and version for equivocation detection
      // Client can detect if server serves different KEM states to different requests
      const userIdForStorage: string = userId || "unknown";
      const storedKemVersion: number | null = localStorage.getItem(`kem_version_${userIdForStorage}`) 
        ? parseInt(localStorage.getItem(`kem_version_${userIdForStorage}`)!, 10) 
        : null;
      const storedServerTimestamp: number | null = localStorage.getItem(`kem_timestamp_${userIdForStorage}`)
        ? parseInt(localStorage.getItem(`kem_timestamp_${userIdForStorage}`)!, 10)
        : null;

      // Detect equivocation: Server serving different KEM states
      if (storedKemVersion !== null && kemResponse.kem_state.version < storedKemVersion) {
        throw new Error(
          `Malicious server detected: Server served stale KEM state (version ${kemResponse.kem_state.version} < stored ${storedKemVersion}). Possible replay attack.`
        );
      }

      // Detect selective withholding: Server serving old timestamp
      if (storedServerTimestamp !== null && kemResponse.server_timestamp < storedServerTimestamp) {
        throw new Error(
          `Malicious server detected: Server served KEM state with older timestamp (${kemResponse.server_timestamp} < stored ${storedServerTimestamp}). Possible selective withholding attack.`
        );
      }

      // Store current version and timestamp for future equivocation detection
      localStorage.setItem(`kem_version_${userIdForStorage}`, kemResponse.kem_state.version.toString());
      localStorage.setItem(`kem_timestamp_${userIdForStorage}`, kemResponse.server_timestamp.toString());
      
      // TAKE phase: Decapsulate mk using IBOPRF output + stored KEM state
      // Security: Integrity verification happens inside kemTake()
      // If wrong password or malicious server, kemTake() will throw
      const mk = await kemTake(kemResponse.kem_state, iboprfKey);
      
      return mk;
    } catch (error) {
      // KEM state not found - this is the first time (GIVE phase)
      const errorMessage = error instanceof Error ? error.message : String(error);
      
      if (errorMessage.includes("not found") || errorMessage.includes("404")) {
        // GIVE phase: Generate random mk and encapsulate
        // Security: mk is randomly generated, independent from IBOPRF output
        const mk = generateMasterKey();
        
        // Encapsulate mk using IBOPRF output
        // This binds mk to authenticated user identity (via IBOPRF)
        const kemState = await kemGive(mk, iboprfKey);
        
        // Store KEM state on server (opaque, server cannot decrypt mk)
        // Server will increment version and return it in response
        await storeKemState(token, kemState);
        
        // After storing, retrieve to get server-assigned version and timestamp
        // This enables future equivocation detection
        try {
          const storedResponse = await retrieveKemState(token);
          const userIdForStorage: string = userId || "unknown";
          localStorage.setItem(`kem_version_${userIdForStorage}`, storedResponse.kem_state.version.toString());
          localStorage.setItem(`kem_timestamp_${userIdForStorage}`, storedResponse.server_timestamp.toString());
        } catch (err) {
          // Non-fatal: version tracking is for detection, not required for functionality
          console.warn("Failed to retrieve stored KEM state for version tracking:", err);
        }
        
        return mk;
      } else {
        // Other error (wrong password, integrity failure, etc.)
        throw error;
      }
    }
  }

  /**
   * Verifies password by attempting to decrypt at least one item.
   * This prevents unauthorized access even if items are visible in IndexedDB.
   * 
   * @param key - Master key derived from password
   * @param items - Encrypted items to verify against
   * @returns true if password is correct, false otherwise
   */
  async function verifyPassword(
    key: Uint8Array,
    items: EncryptedGalleryItem[]
  ): Promise<boolean> {
    // If no items exist, password is considered valid (new user)
    if (items.length === 0) {
      return true;
    }

    // Try to decrypt the first item to verify password
    // If decryption fails, password is wrong
    try {
      const testItem: EncryptedGalleryItem = items[0];
      const { ciphertext, iv } = extractEncryptedData(testItem);
      const itemKey: Uint8Array = deriveItemKey(key, testItem.metadata.id);
      
      // Attempt decryption - will throw if password is wrong
      await decrypt(ciphertext, iv, itemKey);
      
      // If decryption succeeds, password is correct
      return true;
    } catch (error) {
      // Decryption failed - password is incorrect
      return false;
    }
  }

  /**
   * Handles the unlock button click.
   * Verifies password before allowing access to gallery.
   * 
   * Security: Identity is bound to JWT token, not client-provided user_id.
   */
  async function handleUnlock(): Promise<void> {
    if (lockScreenBusy !== null) {
      return;
    }
    setLockScreenBusy("unlock");
    setAppState("LOCKED");
    setErrorMessage("");
    setInfoMessage("");
    setPasswordVerified(false);

    try {
      const token: string = await fetchJwtToken(DEV_USER_ID);
      setJwtToken(token);

      const userId: string | null = getUserIdFromToken(token);
      setAuthenticatedUserId(userId);

      const key: Uint8Array = await deriveMasterKey(password, token, userId);

      const items: EncryptedGalleryItem[] = await getAllEncryptedItems();

      const isValid: boolean = await verifyPassword(key, items);

      if (!isValid) {
        setErrorMessage("Incorrect password. Cannot access gallery.");
        setAppState("ERROR");
        setMasterKey(null);
        setEncryptedItems([]);
        return;
      }

      setMasterKey(key);
      setPasswordVerified(true);
      setEncryptedItems(items);
      setAppState("UNLOCKED");
    } catch (error) {
      const message: string =
        error instanceof Error ? error.message : String(error);
      setErrorMessage(message);
      setAppState("ERROR");
      setMasterKey(null);
      setPasswordVerified(false);
      console.error("Unlock failed:", error);
    } finally {
      setLockScreenBusy(null);
    }
  }

  /**
   * Forgot password: clear server KEM row and local encrypted gallery so a new password can be used.
   * Cannot recover old data without the old password.
   */
  async function handleAccountReset(): Promise<void> {
    if (lockScreenBusy !== null) {
      return;
    }
    const confirmed: boolean = window.confirm(
      "This removes all encrypted gallery data on this device and clears your key envelope on the server. " +
        "You cannot recover files without your current password. Cloud backup objects (if any) are not deleted automatically. Continue?"
    );
    if (!confirmed) {
      return;
    }

    setLockScreenBusy("reset");
    setErrorMessage("");
    setInfoMessage("");
    setAppState("LOCKED");

    try {
      const token: string = await fetchJwtToken(DEV_USER_ID);
      await resetKemStateOnServer(token);
      await clearAllEncryptedItems();
      localStorage.removeItem(`kem_version_${DEV_USER_ID}`);
      localStorage.removeItem(`kem_timestamp_${DEV_USER_ID}`);
      setJwtToken(null);
      setAuthenticatedUserId(null);
      setPassword("");
      setMasterKey(null);
      setEncryptedItems([]);
      setInfoMessage(
        "Reset complete. Choose a new password and tap Unlock to create a fresh vault."
      );
    } catch (error) {
      const message: string =
        error instanceof Error ? error.message : String(error);
      setErrorMessage(message);
      setAppState("ERROR");
      console.error("Account reset failed:", error);
    } finally {
      setLockScreenBusy(null);
    }
  }

  /**
   * Locks the gallery (clears master key from memory).
   */
  function handleLock(): void {
    setMasterKey(null);
    setPasswordVerified(false);
    setDecryptedItems(new Map());
    setAppState("LOCKED");
    setPassword("");
    setErrorMessage("");
    setInfoMessage("");
    setCloudToast(null);
  }

  /**
   * Encrypts and stores a selected file locally and queues cloud backup.
   * Requires password verification.
   */
  async function processFileUpload(file: File): Promise<void> {
    // Security: Verify password is still valid before allowing upload
    if (!masterKey || !passwordVerified) {
      setErrorMessage("Authentication required. Please unlock again.");
      setAppState("ERROR");
      return;
    }

    setUploading(true);

    try {
      // Read file as Uint8Array
      const fileData: Uint8Array = await readFileAsUint8Array(file);

      // Generate unique item ID
      const itemId: string = `item_${Date.now()}_${Math.random().toString(36).substring(7)}`;

      // Derive item-specific key using HKDF
      const itemKey: Uint8Array = deriveItemKey(masterKey, itemId);

      // Encrypt file data
      const { ciphertext, iv } = await encrypt(fileData, itemKey);

      // Create metadata (non-secret)
      const metadata: GalleryItemMetadata = {
        id: itemId,
        filename: file.name,
        type: file.type || "application/octet-stream",
        size: file.size,
        createdAt: Date.now(),
      };

      // Create encrypted item for storage (without remote backup key initially)
      let encryptedItem: EncryptedGalleryItem = createEncryptedItem(
        metadata,
        ciphertext,
        iv
      );

      // Save to IndexedDB immediately (source of truth)
      await saveEncryptedItem(encryptedItem);

      // Cloud backup with toast progress (IndexedDB already has the item)
      if (!authenticatedUserId) {
        throw new Error("Not authenticated");
      }

      const userIdForCloud: string = authenticatedUserId;
      const itemSnapshot: EncryptedGalleryItem = { ...encryptedItem };

      void (async (): Promise<void> => {
        setCloudToast({
          open: true,
          fileLabel: file.name,
          progress: 0,
          phase: "presign",
        });
        try {
          const remoteKey: string = await uploadEncryptedBlob(
            ciphertext,
            iv,
            userIdForCloud,
            itemId,
            (p) => {
              setCloudToast({
                open: true,
                fileLabel: file.name,
                phase: p.phase === "presign" ? "presign" : "upload",
                progress: p.percent,
              });
            }
          );
          const withKey: EncryptedGalleryItem = {
            ...itemSnapshot,
            s3Key: remoteKey,
          };
          await saveEncryptedItem(withKey);
          const refreshed: EncryptedGalleryItem[] = await getAllEncryptedItems();
          setEncryptedItems(refreshed);
          setCloudToast({
            open: true,
            fileLabel: file.name,
            progress: 100,
            phase: "success",
          });
        } catch (err: unknown) {
          const msg: string =
            err instanceof Error ? err.message : String(err);
          console.warn("Cloud upload failed (non-fatal):", err);
          setCloudToast({
            open: true,
            fileLabel: file.name,
            progress: 0,
            phase: "error",
            errorText: msg,
          });
        }
      })();

      // Update state immediately (don't wait for cloud upload)
      const items: EncryptedGalleryItem[] = await getAllEncryptedItems();
      setEncryptedItems(items);
    } catch (error) {
      const message: string =
        error instanceof Error ? error.message : String(error);
      setErrorMessage(`Upload failed: ${message}`);
      setAppState("ERROR");
      console.error("Upload failed:", error);
    } finally {
      setUploading(false);
    }
  }

  async function handleFileInputChange(
    event: React.ChangeEvent<HTMLInputElement>
  ): Promise<void> {
    const file: File | null = event.target.files?.[0] ?? null;
    if (!file) {
      return;
    }
    await processFileUpload(file);
    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  }

  function handleUploadDragEnter(e: React.DragEvent<HTMLDivElement>): void {
    e.preventDefault();
    e.stopPropagation();
    uploadDragDepthRef.current += 1;
    if (!uploading) {
      setUploadDragActive(true);
    }
  }

  function handleUploadDragOver(e: React.DragEvent<HTMLDivElement>): void {
    e.preventDefault();
    e.stopPropagation();
  }

  function handleUploadDragLeave(e: React.DragEvent<HTMLDivElement>): void {
    e.preventDefault();
    e.stopPropagation();
    uploadDragDepthRef.current -= 1;
    if (uploadDragDepthRef.current <= 0) {
      uploadDragDepthRef.current = 0;
      setUploadDragActive(false);
    }
  }

  async function handleUploadDrop(e: React.DragEvent<HTMLDivElement>): Promise<void> {
    e.preventDefault();
    e.stopPropagation();
    uploadDragDepthRef.current = 0;
    setUploadDragActive(false);
    if (uploading) {
      return;
    }
    const file: File | undefined = e.dataTransfer.files?.[0];
    if (!file || file.size === 0) {
      return;
    }
    await processFileUpload(file);
  }

  /**
   * Decrypts and displays a gallery item.
   * If item is not in IndexedDB but has s3Key, downloads from GCS first.
   * Requires password verification.
   */
  async function handleItemClick(item: EncryptedGalleryItem): Promise<void> {
    // Security: Verify password is still valid before allowing decryption
    if (!masterKey || !passwordVerified) {
      setErrorMessage("Authentication required. Please unlock again.");
      setAppState("ERROR");
      return;
    }

    // Check if already decrypted
    if (decryptedItems.has(item.metadata.id)) {
      return; // Already decrypted, no need to decrypt again
    }

    try {
      let ciphertext: Uint8Array;
      let iv: Uint8Array;

      // If item has s3Key but no local data, download from GCS
      // Security: Use authenticated user_id from JWT token
      if (item.s3Key && (!item.ciphertext_b64 || !item.iv_b64)) {
        if (!authenticatedUserId) {
          throw new Error("Not authenticated");
        }
        try {
          const downloaded = await downloadEncryptedBlob(
            item.s3Key,
            authenticatedUserId,
            item.metadata.id
          );
          ciphertext = downloaded.ciphertext;
          iv = downloaded.iv;

          // Save downloaded data to IndexedDB for future use
          const updatedItem: EncryptedGalleryItem = {
            ...item,
            ciphertext_b64: uint8ArrayToBase64(ciphertext),
            iv_b64: uint8ArrayToBase64(iv),
          };
          await saveEncryptedItem(updatedItem);
        } catch (cloudError) {
          throw new Error(
            `Failed to download from cloud storage: ${cloudError instanceof Error ? cloudError.message : String(cloudError)}`
          );
        }
      } else {
        // Extract ciphertext and IV from local storage
        const extracted = extractEncryptedData(item);
        ciphertext = extracted.ciphertext;
        iv = extracted.iv;
      }

      // Derive item-specific key
      const itemKey: Uint8Array = deriveItemKey(masterKey, item.metadata.id);

      // Decrypt
      const plaintext: Uint8Array = await decrypt(ciphertext, iv, itemKey);

      // Create data URL for images
      let dataUrl: string | undefined;
      if (item.metadata.type.startsWith("image/")) {
        // Create Blob from Uint8Array (works at runtime, TypeScript needs assertion)
        const blob: Blob = new Blob([plaintext as BlobPart], { type: item.metadata.type });
        dataUrl = URL.createObjectURL(blob);
      }

      // Store decrypted item
      const decryptedItem: DecryptedItem = {
        metadata: item.metadata,
        data: plaintext,
        dataUrl: dataUrl,
      };

      setDecryptedItems((prev) => new Map(prev).set(item.metadata.id, decryptedItem));
    } catch (error) {
      const message: string =
        error instanceof Error ? error.message : String(error);
      setErrorMessage(`Decryption failed: ${message}`);
      setAppState("ERROR");
      console.error("Decryption failed:", error);
    }
  }

  /**
   * Deletes an encrypted item from IndexedDB and cloud backup.
   * Requires password verification before deletion.
   */
  async function handleDeleteItem(itemId: string): Promise<void> {
    // Security: Verify password is still valid before allowing deletion
    if (!masterKey || !passwordVerified) {
      setErrorMessage("Authentication required. Please unlock again.");
      setAppState("ERROR");
      return;
    }

    try {
      // Find the item to get its backup object key
      const items: EncryptedGalleryItem[] = await getAllEncryptedItems();
      const itemToDelete: EncryptedGalleryItem | undefined = items.find(
        (item: EncryptedGalleryItem) => item.metadata.id === itemId
      );

      // Remove cloud object first (same path as upload: user_id + item_id). Local delete only if cloud OK or GCS disabled.
      if (authenticatedUserId) {
        await deleteEncryptedBlob(
          itemToDelete?.s3Key ?? "",
          authenticatedUserId,
          itemId
        );
      }

      await deleteEncryptedItem(itemId);

      // Update state
      const updatedItems: EncryptedGalleryItem[] = await getAllEncryptedItems();
      setEncryptedItems(updatedItems);
      setDecryptedItems((prev) => {
        const next = new Map(prev);
        next.delete(itemId);
        return next;
      });
    } catch (error) {
      const message: string =
        error instanceof Error ? error.message : String(error);
      setErrorMessage(`Delete failed: ${message}`);
      setAppState("ERROR");
      console.error("Delete failed:", error);
    }
  }

  /**
   * Reads a file as Uint8Array.
   */
  function readFileAsUint8Array(file: File): Promise<Uint8Array> {
    return new Promise((resolve, reject) => {
      const reader: FileReader = new FileReader();
      reader.onload = (e: ProgressEvent<FileReader>) => {
        if (e.target?.result instanceof ArrayBuffer) {
          resolve(new Uint8Array(e.target.result));
        } else {
          reject(new Error("Failed to read file"));
        }
      };
      reader.onerror = () => reject(new Error("File read error"));
      reader.readAsArrayBuffer(file);
    });
  }

  /**
   * Formats file size for display.
   */
  function formatFileSize(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }

  /**
   * Formats date for display.
   */
  function formatDate(timestamp: number): string {
    return new Date(timestamp).toLocaleString();
  }

  // Render based on app state
  if (appState === "LOCKED" || appState === "ERROR") {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-50 px-4 py-12 text-slate-900">
        <div className="w-full max-w-[26rem]">
          <div className="mb-8 text-center">
            <div className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-lg border border-slate-200 bg-white shadow-sm">
              <Shield className="h-7 w-7 text-slate-700" strokeWidth={1.5} aria-hidden />
            </div>
            <h1 className="text-xl font-semibold tracking-tight text-slate-900">
              My Eyes Only
            </h1>
            <p className="mt-2 text-sm text-slate-600">
              Sign in with your vault password to continue.
            </p>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white p-8 shadow-sm">
            {/* Identity is bound to JWT; client cannot spoof user_id. */}

            {authenticatedUserId ? (
              <div className="mb-6 rounded-md border border-slate-200 bg-slate-50 px-3 py-2.5">
                <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                  Session
                </p>
                <p className="mt-1 truncate text-sm text-slate-800">{authenticatedUserId}</p>
              </div>
            ) : null}

            <div className="mb-6">
              <label
                htmlFor="vault-password"
                className="mb-2 block text-xs font-semibold uppercase tracking-wide text-slate-500"
              >
                Password
              </label>
              <input
                id="vault-password"
                type="password"
                placeholder="Enter password"
                value={password}
                onChange={(e: React.ChangeEvent<HTMLInputElement>) =>
                  setPassword(e.target.value)
                }
                onKeyDown={(e: React.KeyboardEvent<HTMLInputElement>) => {
                  if (e.key === "Enter" && lockScreenBusy === null) {
                    void handleUnlock();
                  }
                }}
                disabled={lockScreenBusy !== null}
                autoComplete="current-password"
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 shadow-sm transition-colors focus:border-slate-400 focus:outline-none focus:ring-2 focus:ring-slate-200 disabled:opacity-50"
              />
            </div>

            <button
              type="button"
              onClick={() => void handleUnlock()}
              disabled={lockScreenBusy !== null || !password.trim()}
              className="flex w-full items-center justify-center gap-2 rounded-md border border-slate-800 bg-slate-900 py-2.5 text-sm font-medium text-white shadow-sm transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {lockScreenBusy === "unlock" ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" strokeWidth={2} aria-hidden />
                  Unlocking…
                </>
              ) : (
                "Unlock vault"
              )}
            </button>

            <div className="mt-8 border-t border-slate-100 pt-6">
              <p className="mb-3 text-xs leading-relaxed text-slate-500">
                If you have lost your password, encrypted data cannot be recovered. You may reset this
                device and the server key envelope to start fresh with a new password.
              </p>
              <button
                type="button"
                onClick={() => void handleAccountReset()}
                disabled={lockScreenBusy !== null}
                className="w-full rounded-md border border-red-200 bg-red-50 py-2.5 text-sm font-medium text-red-800 transition-colors hover:bg-red-100 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {lockScreenBusy === "reset" ? "Resetting…" : "Reset account and local data"}
              </button>
            </div>

            {infoMessage ? (
              <div
                className="mt-6 rounded-md border border-emerald-200 bg-emerald-50/90 p-4"
                role="status"
              >
                <p className="text-xs font-semibold uppercase tracking-wide text-emerald-800">
                  Complete
                </p>
                <p className="mt-1 text-sm text-emerald-900">{infoMessage}</p>
              </div>
            ) : null}

            {appState === "ERROR" && errorMessage ? (
              <div className="mt-6 rounded-md border border-red-200 bg-red-50/90 p-4" role="alert">
                <p className="text-xs font-semibold uppercase tracking-wide text-red-800">Error</p>
                <p className="mt-1 text-sm text-red-800">{errorMessage}</p>
              </div>
            ) : null}
          </div>
        </div>
      </div>
    );
  }

  // UNLOCKED state: gallery and upload
  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <header className="sticky top-0 z-40 border-b border-slate-200 bg-white/90 backdrop-blur-md">
        <div className="mx-auto flex h-[3.25rem] max-w-7xl items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <Shield
                className="h-5 w-5 shrink-0 text-slate-600"
                strokeWidth={1.75}
                aria-hidden
              />
              <h1 className="truncate text-[0.9375rem] font-semibold tracking-tight text-slate-900">
                My Eyes Only
              </h1>
            </div>
            <p className="mt-0.5 truncate pl-7 text-[11px] text-slate-500">
              {authenticatedUserId ? `${authenticatedUserId} · ` : ""}
              {encryptedItems.length} stored item{encryptedItems.length !== 1 ? "s" : ""}
            </p>
          </div>
          <button
            type="button"
            onClick={handleLock}
            className="inline-flex shrink-0 items-center gap-2 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 shadow-sm transition-colors hover:bg-slate-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-400"
          >
            <Lock className="h-3.5 w-3.5" strokeWidth={2} aria-hidden />
            Lock vault
          </button>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-4 py-8 sm:px-6 lg:px-8">
        {errorMessage ? (
          <div
            className="mb-8 rounded-lg border border-red-200 bg-red-50/90 px-4 py-3 shadow-sm"
            role="alert"
          >
            <p className="text-xs font-semibold uppercase tracking-wide text-red-800">
              Error
            </p>
            <p className="mt-1 text-sm text-red-700">{errorMessage}</p>
          </div>
        ) : null}

        <section className="mb-10 overflow-hidden rounded-lg border border-slate-200 bg-white shadow-sm">
          <div className="border-b border-slate-100 bg-slate-50/80 px-5 py-3">
            <h2 className="text-[11px] font-semibold uppercase tracking-[0.12em] text-slate-500">
              Upload
            </h2>
            <p className="mt-0.5 text-xs text-slate-600">
              Add a file to your vault. Content is encrypted in the browser before it is saved.
            </p>
          </div>
          <div className="p-5 sm:p-6">
            <div
              className="relative"
              onDragEnter={handleUploadDragEnter}
              onDragOver={handleUploadDragOver}
              onDragLeave={handleUploadDragLeave}
              onDrop={(e: React.DragEvent<HTMLDivElement>) => void handleUploadDrop(e)}
            >
              <div
                className={`rounded-lg border-2 border-dashed transition-colors ${
                  uploadDragActive
                    ? "border-slate-400 bg-slate-50"
                    : "border-slate-200 bg-slate-50/50"
                } ${uploading ? "pointer-events-none opacity-70" : ""}`}
              >
                <input
                  ref={fileInputRef}
                  id="file-upload"
                  type="file"
                  onChange={(e: React.ChangeEvent<HTMLInputElement>) =>
                    void handleFileInputChange(e)
                  }
                  disabled={uploading}
                  className="sr-only"
                />
                <label
                  htmlFor="file-upload"
                  className={`flex cursor-pointer flex-col items-center justify-center px-6 py-14 text-center sm:py-16 ${
                    uploading ? "cursor-wait" : ""
                  }`}
                >
                  <span className="flex h-12 w-12 items-center justify-center rounded-full border border-slate-200 bg-white shadow-sm">
                    <Upload
                      className="h-5 w-5 text-slate-500"
                      strokeWidth={1.75}
                      aria-hidden
                    />
                  </span>
                  <span className="mt-4 text-sm font-medium text-slate-800">
                    Drop a file here or browse
                  </span>
                  <span className="mt-1 max-w-md text-xs leading-relaxed text-slate-500">
                    Supported: any file type. Maximum size depends on your browser and device memory.
                  </span>
                  <span className="mt-5 inline-flex items-center rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 shadow-sm">
                    Choose file
                  </span>
                </label>
              </div>
              {uploading ? (
                <div
                  className="absolute inset-0 flex flex-col items-center justify-center rounded-lg bg-white/85 backdrop-blur-[2px]"
                  aria-live="polite"
                >
                  <Loader2
                    className="h-8 w-8 animate-spin text-slate-600"
                    strokeWidth={1.75}
                    aria-hidden
                  />
                  <p className="mt-3 text-xs font-medium text-slate-600">
                    Encrypting and saving…
                  </p>
                </div>
              ) : null}
            </div>
            <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-slate-100 pt-4 text-[11px] text-slate-500">
              <span className="inline-flex items-center gap-1.5">
                <Shield className="h-3.5 w-3.5 text-slate-400" strokeWidth={2} aria-hidden />
                Client-side AES encryption
              </span>
              <span className="hidden text-slate-300 sm:inline" aria-hidden>
                |
              </span>
              <span className="inline-flex items-center gap-1.5">
                <Cloud className="h-3.5 w-3.5 text-slate-400" strokeWidth={2} aria-hidden />
                Optional cloud backup after local save
              </span>
            </div>
          </div>
        </section>

        <section>
          <div className="mb-4 flex items-end justify-between gap-4">
            <div>
              <h2 className="text-[11px] font-semibold uppercase tracking-[0.12em] text-slate-500">
                Library
              </h2>
              <p className="mt-0.5 text-xs text-slate-600">
                Select an item to decrypt and preview in this session.
              </p>
            </div>
          </div>

          {encryptedItems.length === 0 ? (
            <div className="rounded-lg border border-dashed border-slate-200 bg-white px-8 py-20 text-center shadow-sm">
              <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-full border border-slate-200 bg-slate-50">
                <ImageIcon
                  className="h-6 w-6 text-slate-400"
                  strokeWidth={1.5}
                  aria-hidden
                />
              </div>
              <p className="mt-5 text-sm font-medium text-slate-800">No items yet</p>
              <p className="mx-auto mt-2 max-w-sm text-xs leading-relaxed text-slate-500">
                Upload a file using the area above. Your data stays encrypted at rest; only you can
                unlock it with your password.
              </p>
            </div>
          ) : (
            <ul className="grid list-none grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-3">
              {encryptedItems.map((item: EncryptedGalleryItem) => {
                const decrypted: DecryptedItem | undefined = decryptedItems.get(
                  item.metadata.id
                );
                const isImage: boolean = item.metadata.type.startsWith("image/");

                return (
                  <li key={item.metadata.id}>
                    <article className="overflow-hidden rounded-lg border border-slate-200 bg-white shadow-sm transition-shadow duration-200 hover:shadow-md">
                      <button
                        type="button"
                        className="relative flex aspect-square w-full cursor-pointer items-center justify-center bg-slate-100 text-left transition-colors hover:bg-slate-100/80 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-slate-400"
                        onClick={() => void handleItemClick(item)}
                      >
                        {decrypted && isImage && decrypted.dataUrl ? (
                          <img
                            src={decrypted.dataUrl}
                            alt={item.metadata.filename}
                            className="h-full w-full object-cover"
                          />
                        ) : decrypted && !isImage ? (
                          <div className="flex flex-col items-center gap-3 p-6">
                            <FileText
                              className="h-10 w-10 text-slate-400"
                              strokeWidth={1.25}
                              aria-hidden
                            />
                            <span className="max-w-full break-all text-center text-xs font-medium text-slate-700">
                              {item.metadata.filename}
                            </span>
                            <span className="text-[11px] text-slate-500">
                              {formatFileSize(item.metadata.size)}
                            </span>
                          </div>
                        ) : (
                          <div className="flex flex-col items-center gap-3 p-8">
                            <Lock
                              className="h-9 w-9 text-slate-400"
                              strokeWidth={1.25}
                              aria-hidden
                            />
                            <span className="text-xs font-medium text-slate-600">
                              Encrypted
                            </span>
                            <span className="text-[11px] text-slate-500">
                              Click to decrypt
                            </span>
                          </div>
                        )}
                      </button>
                      <div className="border-t border-slate-100 p-4">
                        <p className="truncate text-sm font-medium text-slate-900">
                          {item.metadata.filename}
                        </p>
                        <p className="mt-1 text-[11px] text-slate-500">
                          {formatFileSize(item.metadata.size)} · {formatDate(item.metadata.createdAt)}
                        </p>
                        <div className="mt-3 flex items-center gap-2">
                          <span
                            className={`inline-flex items-center rounded px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${
                              decrypted
                                ? "bg-emerald-50 text-emerald-800 ring-1 ring-inset ring-emerald-200/80"
                                : "bg-slate-100 text-slate-600 ring-1 ring-inset ring-slate-200/80"
                            }`}
                          >
                            {decrypted ? "Unlocked" : "Locked"}
                          </span>
                          {item.s3Key ? (
                            <span className="inline-flex items-center gap-0.5 text-[10px] font-medium text-slate-500">
                              <Cloud className="h-3 w-3" strokeWidth={2} aria-hidden />
                              Cloud
                            </span>
                          ) : null}
                          <button
                            type="button"
                            onClick={(e: React.MouseEvent<HTMLButtonElement>) => {
                              e.stopPropagation();
                              void handleDeleteItem(item.metadata.id);
                            }}
                            className="ml-auto inline-flex items-center gap-1 rounded-md border border-transparent px-2 py-1 text-[11px] font-medium text-red-700 transition-colors hover:border-red-200 hover:bg-red-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-red-300"
                          >
                            <Trash2 className="h-3.5 w-3.5" strokeWidth={2} aria-hidden />
                            Remove
                          </button>
                        </div>
                      </div>
                    </article>
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      </main>

      <CloudBackupToast
        open={cloudToast?.open ?? false}
        fileLabel={cloudToast?.fileLabel ?? ""}
        progress={cloudToast?.progress ?? 0}
        phase={cloudToast?.phase ?? "presign"}
        errorText={cloudToast?.errorText}
        onDismiss={() => setCloudToast(null)}
      />
    </div>
  );
}
