/**
 * IndexedDB storage layer for encrypted gallery items.
 * 
 * Replaces localStorage to support large binary files.
 * All operations are fully async and browser-only.
 * 
 * Security: Only ciphertext, IV, and non-secret metadata are stored.
 * Plaintext NEVER touches IndexedDB.
 */

const DATABASE_NAME: string = "pbcs_gallery";
const DATABASE_VERSION: number = 1;
const STORE_NAME: string = "items";

/**
 * Opens the IndexedDB database.
 * Creates database and object store if they don't exist.
 * 
 * @returns Promise resolving to IDBDatabase instance
 * @throws Error if database cannot be opened
 */
export function openDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request: IDBOpenDBRequest = indexedDB.open(DATABASE_NAME, DATABASE_VERSION);

    request.onerror = () => {
      reject(
        new Error(
          `Failed to open IndexedDB: ${request.error?.message || "Unknown error"}`
        )
      );
    };

    request.onsuccess = () => {
      const db: IDBDatabase = request.result;
      resolve(db);
    };

    request.onupgradeneeded = (event: IDBVersionChangeEvent) => {
      const db: IDBDatabase = (event.target as IDBOpenDBRequest).result;

      // Create object store if it doesn't exist
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        const objectStore: IDBObjectStore = db.createObjectStore(STORE_NAME, {
          keyPath: "metadata.id",
        });

        // Create index on createdAt for sorting
        objectStore.createIndex("createdAt", "metadata.createdAt", { unique: false });
      }
    };
  });
}

/**
 * Retrieves all encrypted items from IndexedDB.
 * 
 * @returns Promise resolving to array of encrypted items
 * @throws Error if retrieval fails
 */
export async function getAllEncryptedItems(): Promise<
  Array<{
    metadata: {
      id: string;
      filename: string;
      type: string;
      size: number;
      createdAt: number;
    };
    ciphertext_b64: string;
    iv_b64: string;
    s3Key?: string;
  }>
> {
  const db: IDBDatabase = await openDatabase();

  return new Promise((resolve, reject) => {
    const transaction: IDBTransaction = db.transaction([STORE_NAME], "readonly");
    const store: IDBObjectStore = transaction.objectStore(STORE_NAME);
    const request: IDBRequest = store.getAll();

    request.onerror = () => {
      db.close();
      reject(
        new Error(
          `Failed to retrieve items: ${request.error?.message || "Unknown error"}`
        )
      );
    };

    request.onsuccess = () => {
      const items: Array<{
        metadata: {
          id: string;
          filename: string;
          type: string;
          size: number;
          createdAt: number;
        };
        ciphertext_b64: string;
        iv_b64: string;
        s3Key?: string;
      }> = request.result || [];

      // Validate structure
      for (const item of items) {
        if (!item.metadata || !item.ciphertext_b64 || !item.iv_b64) {
          db.close();
          reject(new Error("Invalid gallery item structure in IndexedDB"));
          return;
        }
      }

      db.close();
      resolve(items);
    };
  });
}

/**
 * Saves an encrypted item to IndexedDB.
 * 
 * @param item - Encrypted item (ciphertext + IV + metadata + optional s3Key)
 * @throws Error if save fails
 */
export async function saveEncryptedItem(item: {
  metadata: {
    id: string;
    filename: string;
    type: string;
    size: number;
    createdAt: number;
  };
  ciphertext_b64: string;
  iv_b64: string;
  s3Key?: string;
}): Promise<void> {
  // Validate required fields
  if (!item.metadata || !item.ciphertext_b64 || !item.iv_b64) {
    throw new Error("Invalid item structure: missing required fields");
  }

  if (!item.metadata.id) {
    throw new Error("Invalid item structure: metadata.id is required");
  }

  const db: IDBDatabase = await openDatabase();

  return new Promise((resolve, reject) => {
    const transaction: IDBTransaction = db.transaction([STORE_NAME], "readwrite");
    const store: IDBObjectStore = transaction.objectStore(STORE_NAME);
    const request: IDBRequest = store.put(item);

    request.onerror = () => {
      db.close();
      reject(
        new Error(
          `Failed to save item: ${request.error?.message || "Unknown error"}`
        )
      );
    };

    request.onsuccess = () => {
      db.close();
      resolve();
    };
  });
}

/**
 * Deletes an encrypted item from IndexedDB.
 * 
 * @param itemId - ID of the item to delete
 * @throws Error if deletion fails
 */
export async function deleteEncryptedItem(itemId: string): Promise<void> {
  if (!itemId || itemId.trim().length === 0) {
    throw new Error("Item ID cannot be empty");
  }

  const db: IDBDatabase = await openDatabase();

  return new Promise((resolve, reject) => {
    const transaction: IDBTransaction = db.transaction([STORE_NAME], "readwrite");
    const store: IDBObjectStore = transaction.objectStore(STORE_NAME);
    const request: IDBRequest = store.delete(itemId);

    request.onerror = () => {
      db.close();
      reject(
        new Error(
          `Failed to delete item: ${request.error?.message || "Unknown error"}`
        )
      );
    };

    request.onsuccess = () => {
      db.close();
      resolve();
    };
  });
}

/**
 * Clears all encrypted items from IndexedDB.
 * 
 * @throws Error if clearing fails
 */
export async function clearAllEncryptedItems(): Promise<void> {
  const db: IDBDatabase = await openDatabase();

  return new Promise((resolve, reject) => {
    const transaction: IDBTransaction = db.transaction([STORE_NAME], "readwrite");
    const store: IDBObjectStore = transaction.objectStore(STORE_NAME);
    const request: IDBRequest = store.clear();

    request.onerror = () => {
      db.close();
      reject(
        new Error(
          `Failed to clear items: ${request.error?.message || "Unknown error"}`
        )
      );
    };

    request.onsuccess = () => {
      db.close();
      resolve();
    };
  });
}

