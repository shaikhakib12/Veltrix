import type { StorageInterface } from './storage-interface.js';
import { MemoryStore } from './memory-store.js';
import { DynamoDBStore } from './dynamodb-store.js';
import { SupabaseStore } from './supabase-store.js';

let storageInstance: StorageInterface | null = null;

export function getStorage(): StorageInterface {
  if (!storageInstance) {
    const mode = process.env.STORAGE_MODE || 'memory';
    const isProd = process.env.NODE_ENV === 'production';

    if (mode === 'aws') {
      try {
        storageInstance = new DynamoDBStore();
      } catch (err) {
        const message = (err as Error).message;
        if (isProd || process.env.ALLOW_MEMORY_FALLBACK !== 'true') {
          throw new Error(
            `STORAGE_INIT_FAILED: Unable to initialize DynamoDBStore in STORAGE_MODE=aws (${message}). Refusing silent fallback to volatile MemoryStore.`
          );
        }
        console.warn(
          `[VELTRIX] Failed to initialize DynamoDBStore (${message}); falling back to MemoryStore because ALLOW_MEMORY_FALLBACK=true in non-production mode.`
        );
        storageInstance = new MemoryStore();
      }
    } else if (mode === 'supabase') {
      // Always fail closed for Supabase mode — never silently fall back to volatile MemoryStore
      storageInstance = new SupabaseStore();
    } else if (mode === 'memory') {
      if (isProd && process.env.ALLOW_MEMORY_STORAGE_IN_PROD !== 'true') {
        throw new Error(
          'PRODUCTION_CONFIG_ERROR: STORAGE_MODE=memory is prohibited in production unless ALLOW_MEMORY_STORAGE_IN_PROD=true is explicitly set for ephemeral evaluation.'
        );
      }
      storageInstance = new MemoryStore();
    } else {
      throw new Error(
        `INVALID_STORAGE_MODE: Unsupported STORAGE_MODE '${mode}'. Expected 'supabase', 'aws', or 'memory'.`
      );
    }
  }
  return storageInstance;
}

export function resetStorageForTesting(instance?: StorageInterface): void {
  storageInstance = instance || null;
}

export * from './storage-interface.js';
export * from './memory-store.js';
export * from './dynamodb-store.js';
export * from './supabase-store.js';
export * from './supabase-evidence-storage.js';
