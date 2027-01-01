import type { AuthProvider } from './auth-interface.js';
import { LocalAuthProvider } from './local-auth-provider.js';
import { CognitoAuthProvider } from './cognito-auth-provider.js';
import { SupabaseAuthProvider } from './supabase-auth-provider.js';

let authProviderInstance: AuthProvider | null = null;

export function getAuthProvider(): AuthProvider {
  if (!authProviderInstance) {
    const authMode = process.env.AUTH_MODE;
    const storageMode = process.env.STORAGE_MODE || 'memory';

    if (authMode === 'supabase') {
      authProviderInstance = new SupabaseAuthProvider();
    } else if (authMode === 'cognito' || (storageMode === 'aws' && process.env.COGNITO_CLIENT_ID)) {
      authProviderInstance = new CognitoAuthProvider();
    } else {
      authProviderInstance = new LocalAuthProvider();
    }
  }
  return authProviderInstance;
}

export function resetAuthProviderForTesting(provider?: AuthProvider): void {
  authProviderInstance = provider || null;
}

export * from './auth-interface.js';
export * from './jwt-service.js';
export * from './local-auth-provider.js';
export * from './cognito-auth-provider.js';
export * from './supabase-auth-provider.js';
