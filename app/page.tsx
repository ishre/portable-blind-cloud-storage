"use client";

import { useState, useRef } from "react";
import { blindPassword, unblind, deriveFinalKey } from "@/lib/crypto";
import { callKeyServer } from "@/lib/keyServer";
import { deriveItemKey } from "@/lib/kdf";
import { encrypt, decrypt } from "@/lib/aes";
import {
  getAllEncryptedItems,
  saveEncryptedItem,
  deleteEncryptedItem,
  createEncryptedItem,
  extractEncryptedData,
  type EncryptedGalleryItem,
  type GalleryItemMetadata,
} from "@/lib/storage";
import { uploadEncryptedBlob, downloadEncryptedBlob, deleteEncryptedBlob } from "@/lib/s3";
import { uint8ArrayToBase64 } from "@/lib/encoding";

type AppState = "LOCKED" | "UNLOCKING" | "UNLOCKED" | "ERROR";

interface DecryptedItem {
  metadata: GalleryItemMetadata;
  data: Uint8Array; // Decrypted file data
  dataUrl?: string; // For images: data URL for preview
}

export default function Page() {
  // Authentication state
  const [appState, setAppState] = useState<AppState>("LOCKED");
  const [password, setPassword] = useState<string>("");
  const [userId, setUserId] = useState<string>("shreyash_123");
  const [errorMessage, setErrorMessage] = useState<string>("");
  const [masterKey, setMasterKey] = useState<Uint8Array | null>(null);
  const [passwordVerified, setPasswordVerified] = useState<boolean>(false);

  // Gallery state
  const [encryptedItems, setEncryptedItems] = useState<EncryptedGalleryItem[]>([]);
  const [decryptedItems, setDecryptedItems] = useState<Map<string, DecryptedItem>>(new Map());
  const [uploading, setUploading] = useState<boolean>(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  /**
   * Derives the master key from password and user ID using IBOPRF.
   * This is the core cryptographic operation (DO NOT MODIFY).
   */
  async function deriveMasterKey(
    pwd: string,
    uid: string
  ): Promise<Uint8Array> {
    if (!pwd || pwd.trim().length === 0) {
      throw new Error("Password cannot be empty");
    }

    if (!uid || uid.trim().length === 0) {
      throw new Error("User ID cannot be empty");
    }

    // Step 1: Blind the password
    const { blinded, r } = blindPassword(pwd);

    // Step 2: Send blinded element to key server
    const evaluated = await callKeyServer(uid, blinded);

    // Step 3: Unblind the server's response
    const unblinded = unblind(evaluated, r);

    // Step 4: Derive final symmetric key (32-byte master key)
    const masterKey = deriveFinalKey(unblinded);

    return masterKey;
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
   */
  async function handleUnlock(): Promise<void> {
    setAppState("UNLOCKING");
    setErrorMessage("");
    setPasswordVerified(false);

    try {
      // Step 1: Derive master key from password
      const key = await deriveMasterKey(password, userId);
      
      // Step 2: Load encrypted items from IndexedDB
      const items: EncryptedGalleryItem[] = await getAllEncryptedItems();
      
      // Step 3: Verify password by attempting to decrypt at least one item
      // This prevents unauthorized access even if items exist in IndexedDB
      const isValid: boolean = await verifyPassword(key, items);
      
      if (!isValid) {
        // Password is wrong - don't allow access
        setErrorMessage("Incorrect password. Cannot access gallery.");
        setAppState("ERROR");
        setMasterKey(null);
        setEncryptedItems([]);
        return;
      }
      
      // Step 4: Password verified - allow access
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
  }

  /**
   * Handles file upload and encryption.
   * Requires password verification.
   */
  async function handleFileUpload(event: React.ChangeEvent<HTMLInputElement>): Promise<void> {
    const file: File | null = event.target.files?.[0] || null;
    if (!file) {
      return;
    }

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

      // Create encrypted item for storage (without s3Key initially)
      let encryptedItem: EncryptedGalleryItem = createEncryptedItem(
        metadata,
        ciphertext,
        iv
      );

      // Save to IndexedDB immediately (source of truth)
      await saveEncryptedItem(encryptedItem);

      // Upload to S3 in background (non-blocking)
      // If upload fails, IndexedDB still has the item
      uploadEncryptedBlob(ciphertext, iv, userId, itemId)
        .then((s3Key: string) => {
          // Update item with S3 key
          encryptedItem.s3Key = s3Key;
          saveEncryptedItem(encryptedItem)
            .then(() => {
              // Refresh items list to show updated s3Key
              getAllEncryptedItems().then((items: EncryptedGalleryItem[]) => {
                setEncryptedItems(items);
              });
            })
            .catch((err: Error) => {
              console.warn("Failed to update item with S3 key:", err);
              // Non-fatal - item is still in IndexedDB
            });
        })
        .catch((err: Error) => {
          console.warn("S3 upload failed (non-fatal):", err);
          // Non-fatal - item is still saved in IndexedDB
        });

      // Update state immediately (don't wait for S3)
      const items: EncryptedGalleryItem[] = await getAllEncryptedItems();
      setEncryptedItems(items);

      // Clear file input
      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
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

  /**
   * Decrypts and displays a gallery item.
   * If item is not in IndexedDB but has s3Key, downloads from S3 first.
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

      // If item has s3Key but no local data, download from S3
      if (item.s3Key && (!item.ciphertext_b64 || !item.iv_b64)) {
        try {
          const downloaded = await downloadEncryptedBlob(
            item.s3Key,
            userId,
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
        } catch (s3Error) {
          throw new Error(
            `Failed to download from S3: ${s3Error instanceof Error ? s3Error.message : String(s3Error)}`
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
   * Deletes an encrypted item from IndexedDB and S3.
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
      // Find the item to get its S3 key
      const items: EncryptedGalleryItem[] = await getAllEncryptedItems();
      const itemToDelete: EncryptedGalleryItem | undefined = items.find(
        (item: EncryptedGalleryItem) => item.metadata.id === itemId
      );

      // Delete from IndexedDB first
      await deleteEncryptedItem(itemId);

      // Delete from S3 if item has s3Key (non-blocking)
      if (itemToDelete?.s3Key) {
        deleteEncryptedBlob(itemToDelete.s3Key, userId, itemId)
          .then(() => {
            console.log("S3 deletion successful for item:", itemId);
          })
          .catch((s3Error: Error) => {
            // S3 deletion failure is non-fatal - item already deleted from IndexedDB
            console.warn("S3 deletion failed (non-fatal):", s3Error);
          });
      }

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
  if (appState === "LOCKED" || appState === "UNLOCKING" || appState === "ERROR") {
  return (
      <div className="min-h-screen bg-gradient-to-br from-gray-50 to-gray-100 flex items-center justify-center p-6">
        <div className="w-full max-w-md">
          <div className="text-center mb-8">
            <div className="inline-flex items-center justify-center w-16 h-16 rounded-2xl bg-gradient-to-br from-blue-500 to-blue-600 mb-4 shadow-lg">
              <svg
                className="w-8 h-8 text-white"
                fill="none"
                stroke="currentColor"
                viewBox="0 0 24 24"
              >
                <path
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  strokeWidth={2}
                  d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"
                />
              </svg>
            </div>
            <h1 className="text-3xl font-bold text-gray-900 mb-2">
              🔐 My Eyes Only
            </h1>
            <p className="text-gray-600 text-sm">
              Encrypted Gallery - Enter password to unlock
            </p>
          </div>

          <div className="bg-white rounded-2xl shadow-lg border border-gray-200 p-8">
            <div className="mb-6">
              <label className="block text-sm font-semibold text-gray-700 mb-2">
                User ID
              </label>
              <input
                type="text"
                placeholder="Enter user ID"
                value={userId}
                onChange={(e: React.ChangeEvent<HTMLInputElement>) =>
                  setUserId(e.target.value)
                }
                disabled={appState === "UNLOCKING"}
                className="w-full px-4 py-3 bg-gray-50 border border-gray-300 rounded-xl text-gray-900 placeholder-gray-400 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent disabled:opacity-50"
              />
            </div>

            <div className="mb-8">
              <label className="block text-sm font-semibold text-gray-700 mb-2">
                Password
              </label>
      <input
        type="password"
        placeholder="Enter secret password"
        value={password}
                onChange={(e: React.ChangeEvent<HTMLInputElement>) =>
                  setPassword(e.target.value)
                }
                onKeyDown={(e: React.KeyboardEvent<HTMLInputElement>) => {
                  if (e.key === "Enter" && appState !== "UNLOCKING") {
                    handleUnlock();
                  }
                }}
                disabled={appState === "UNLOCKING"}
                className="w-full px-4 py-3 bg-gray-50 border border-gray-300 rounded-xl text-gray-900 placeholder-gray-400 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent disabled:opacity-50"
              />
            </div>

            <button
              onClick={handleUnlock}
              disabled={
                appState === "UNLOCKING" || !password.trim() || !userId.trim()
              }
              className="w-full py-3.5 bg-blue-600 text-white rounded-xl font-semibold shadow-md hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed transition-all duration-200 flex items-center justify-center gap-2"
            >
              {appState === "UNLOCKING" ? (
                <>
                  <div className="w-5 h-5 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                  Unlocking…
                </>
              ) : (
                "Unlock"
              )}
      </button>

            {appState === "ERROR" && errorMessage && (
              <div className="mt-6 p-4 bg-red-50 border border-red-200 rounded-xl">
                <p className="font-semibold text-red-900 mb-1">Error</p>
                <p className="text-red-700 text-sm">{errorMessage}</p>
              </div>
            )}
          </div>
        </div>
      </div>
    );
  }

  // UNLOCKED state: Show gallery
  return (
    <div className="min-h-screen bg-gradient-to-br from-gray-50 to-gray-100 p-6">
      <div className="max-w-6xl mx-auto">
        {/* Header */}
        <div className="bg-white rounded-2xl shadow-lg border border-gray-200 p-6 mb-6">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-2xl font-bold text-gray-900 mb-1">
                🔐 My Eyes Only Gallery
              </h1>
              <p className="text-gray-600 text-sm">
                {encryptedItems.length} encrypted item{encryptedItems.length !== 1 ? "s" : ""}
              </p>
            </div>
            <div className="flex items-center gap-4">
              <input
                ref={fileInputRef}
                type="file"
                onChange={handleFileUpload}
                disabled={uploading}
                className="hidden"
                id="file-upload"
              />
              <label
                htmlFor="file-upload"
                className={`px-4 py-2 rounded-xl font-semibold cursor-pointer transition-all ${
                  uploading
                    ? "bg-gray-400 text-white cursor-not-allowed"
                    : "bg-blue-600 text-white hover:bg-blue-700"
                }`}
              >
                {uploading ? "Uploading…" : "+ Upload"}
              </label>
              <button
                onClick={handleLock}
                className="px-4 py-2 bg-red-600 text-white rounded-xl font-semibold hover:bg-red-700 transition-all"
              >
                🔒 Lock
              </button>
            </div>
          </div>
        </div>

        {/* Error Message */}
        {errorMessage && (
          <div className="bg-red-50 border border-red-200 rounded-xl p-4 mb-6">
            <p className="font-semibold text-red-900 mb-1">Error</p>
            <p className="text-red-700 text-sm">{errorMessage}</p>
          </div>
        )}

        {/* Gallery Grid */}
        {encryptedItems.length === 0 ? (
          <div className="bg-white rounded-2xl shadow-lg border border-gray-200 p-12 text-center">
            <p className="text-gray-500 text-lg mb-4">No items in gallery</p>
            <p className="text-gray-400 text-sm">
              Upload a file to get started. All files are encrypted before storage.
            </p>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
            {encryptedItems.map((item: EncryptedGalleryItem) => {
              const decrypted = decryptedItems.get(item.metadata.id);
              const isImage = item.metadata.type.startsWith("image/");

              return (
                <div
                  key={item.metadata.id}
                  className="bg-white rounded-2xl shadow-lg border border-gray-200 overflow-hidden hover:shadow-xl transition-shadow"
                >
                  {/* Preview Area */}
                  <div
                    className="aspect-square bg-gray-100 flex items-center justify-center cursor-pointer"
                    onClick={() => handleItemClick(item)}
                  >
                    {decrypted && isImage && decrypted.dataUrl ? (
                      <img
                        src={decrypted.dataUrl}
                        alt={item.metadata.filename}
                        className="w-full h-full object-cover"
                      />
                    ) : decrypted && !isImage ? (
                      <div className="p-4 text-center">
                        <div className="text-4xl mb-2">📄</div>
                        <p className="text-xs text-gray-600 break-all">
                          {item.metadata.filename}
                        </p>
                        <p className="text-xs text-gray-400 mt-2">
                          {formatFileSize(item.metadata.size)}
                        </p>
                      </div>
                    ) : (
                      <div className="text-center p-4">
                        <div className="text-4xl mb-2">🔒</div>
                        <p className="text-sm text-gray-600">Click to decrypt</p>
                      </div>
                    )}
                  </div>

                  {/* Item Info */}
                  <div className="p-4">
                    <p className="font-semibold text-gray-900 text-sm mb-1 truncate">
                      {item.metadata.filename}
                    </p>
                    <p className="text-xs text-gray-500 mb-2">
                      {formatFileSize(item.metadata.size)} • {formatDate(item.metadata.createdAt)}
                    </p>
                    <div className="flex items-center gap-2">
                      {decrypted ? (
                        <span className="text-xs px-2 py-1 bg-green-100 text-green-700 rounded">
                          Decrypted
                        </span>
                      ) : (
                        <span className="text-xs px-2 py-1 bg-gray-100 text-gray-700 rounded">
                          Encrypted
                        </span>
                      )}
                      <button
                        onClick={(e: React.MouseEvent) => {
                          e.stopPropagation();
                          handleDeleteItem(item.metadata.id);
                        }}
                        className="ml-auto text-xs px-2 py-1 bg-red-100 text-red-700 rounded hover:bg-red-200 transition-colors"
                      >
                        Delete
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
