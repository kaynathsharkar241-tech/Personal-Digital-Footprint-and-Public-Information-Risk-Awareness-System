export const IDENTITY_ASSET_TYPES = [
  'full_name',
  'email',
  'username',
  'phone',
  'domain',
  'social_profile',
  'other',
] as const;

export type IdentityAssetType = (typeof IDENTITY_ASSET_TYPES)[number];

export interface NormalizedIdentityAsset {
  type: IdentityAssetType;
  value: string;
  normalizedValue: string;
}

export function normalizeIdentityAsset(
  typeInput: unknown,
  valueInput: unknown
): NormalizedIdentityAsset {
  const type = String(typeInput || '') as IdentityAssetType;
  if (!IDENTITY_ASSET_TYPES.includes(type)) {
    throw new Error('Choose a supported identity identifier type.');
  }

  let value = String(valueInput || '').trim().replace(/\s+/g, ' ');
  if (value.length < 2 || value.length > 200) {
    throw new Error('Identifier must contain between 2 and 200 characters.');
  }
  if (/[\u0000-\u001f\u007f]/.test(value)) {
    throw new Error('Identifier contains unsupported control characters.');
  }

  if (type === 'email' && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) {
    throw new Error('Enter a valid email address.');
  }
  if (type === 'domain') {
    const domain = value.toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
    if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(domain)) {
      throw new Error('Enter a valid domain name.');
    }
    // Store the bare hostname: domain lookups (certificates, DNS, RDAP)
    // need "example.com", not "https://Example.com/".
    value = domain;
  }
  if (type === 'social_profile' && !/^https:\/\/[^\s/]+\/.+/i.test(value)) {
    throw new Error('Enter a full HTTPS social-profile URL.');
  }
  if (type === 'phone' && (!/^[+()\d .-]{7,30}$/.test(value) || (value.match(/\d/g) || []).length < 7)) {
    throw new Error('Enter a valid phone number containing at least seven digits.');
  }

  const normalizedValue = type === 'full_name'
    ? value.toLocaleLowerCase()
    : type === 'phone'
      ? value.replace(/[^\d+]/g, '')
      : value.toLocaleLowerCase();

  return { type, value, normalizedValue };
}

export function buildImageSearchQuery(values: string[]): string {
  const safeValues = values
    .map((value) => String(value).trim())
    .filter((value) => value.length >= 2 && value.length <= 200)
    .slice(0, 3);
  if (!safeValues.length) {
    throw new Error('Add at least one authorized identity identifier first.');
  }
  return safeValues.map((value) => `"${value.replace(/["\\]/g, ' ')}"`).join(' OR ');
}
