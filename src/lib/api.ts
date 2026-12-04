import {
  startAuthentication,
  startRegistration,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/browser';

// In-memory session token (never persisted in localStorage or sessionStorage).
// Native mobile builds set VITE_API_BASE_URL to the HTTPS PrivacyMonitor API origin.
const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/+$/, '');

function resolveApiUrl(url: string): string {
  if (/^https?:\/\//i.test(url)) return url;
  if (!API_BASE_URL) return url;
  return `${API_BASE_URL}${url.startsWith('/') ? '' : '/'}${url}`;
}

let sessionToken: string | null = null;

export function setSessionToken(token: string | null) {
  sessionToken = token;
}

export function getSessionToken(): string | null {
  return sessionToken;
}

export async function apiRequest<T>(
  url: string,
  options: RequestInit = {},
  extraHeaders: Record<string, string> = {}
): Promise<T> {
  const headers: Record<string, string> = {
    ...extraHeaders,
  };
  if (options.body && !(options.body instanceof FormData)) {
    headers['Content-Type'] = 'application/json';
  }
  if (sessionToken) {
    headers.Authorization = `Bearer ${sessionToken}`;
  }

  const res = await fetch(resolveApiUrl(url), { ...options, headers });
  const contentType = res.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `Request failed with status ${res.status}`);
    }
    return data as T;
  }
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `Request failed with status ${res.status}`);
  }
  return (await res.blob()) as unknown as T;
}

export async function fetchProtectedBlobUrl(url: string): Promise<string> {
  const headers: Record<string, string> = {};
  if (sessionToken) headers.Authorization = `Bearer ${sessionToken}`;

  const res = await fetch(resolveApiUrl(url), { headers });
  if (!res.ok) throw new Error(`Failed to fetch protected resource (${res.status})`);
  const blob = await res.blob();
  return URL.createObjectURL(blob);
}

export function fileToDataUrl(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(new Error('Could not read selected file.'));
    reader.readAsDataURL(file);
  });
}

export async function registerBrowserPasskey(label: string, currentPassword: string) {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error('WebAuthn passkeys are not supported in this browser context.');
  }
  const { options } = await apiRequest<{ options: PublicKeyCredentialCreationOptionsJSON }>(
    '/api/auth/passkey/register/options',
    {
      method: 'POST',
      body: JSON.stringify({ currentPassword }),
    }
  );

  const response = await startRegistration({ optionsJSON: options });

  return apiRequest<{ ok: boolean; user: unknown }>('/api/auth/passkey/register/verify', {
    method: 'POST',
    body: JSON.stringify({
      challenge: options.challenge,
      label,
      response,
    }),
  });
}

export async function authenticateWithPasskey(email: string) {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error('WebAuthn passkeys are not supported in this browser context.');
  }
  const { options } = await apiRequest<{ options: PublicKeyCredentialRequestOptionsJSON }>(
    '/api/auth/passkey/authenticate/options',
    {
      method: 'POST',
      body: JSON.stringify({ email }),
    }
  );

  const response = await startAuthentication({ optionsJSON: options });

  return apiRequest<{ token: string; user: unknown }>('/api/auth/passkey/authenticate/verify', {
    method: 'POST',
    body: JSON.stringify({
      challenge: options.challenge,
      response,
    }),
  });
}
