const encoder = new TextEncoder();

export function hex(bytes) {
  return Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, '0')).join('');
}

export function unhex(value) {
  if (!/^(?:[a-f0-9]{2})+$/.test(value)) throw new Error('Invalid encoded key.');
  return Uint8Array.from(value.match(/../g), pair => parseInt(pair, 16));
}

export const digest = bytes => crypto.subtle.digest('SHA-256', bytes);

export async function installerKey(bytes) {
  // A published SHA-256 checksum alone must never unlock the feed.
  const prefix = encoder.encode('H2MS installer proof v1\0');
  const input = new Uint8Array(prefix.length + bytes.byteLength);
  input.set(prefix);
  input.set(new Uint8Array(bytes), prefix.length);
  return digest(input);
}

export async function seal(keyBytes, bytes, purpose) {
  const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encoder.encode(purpose) }, key, bytes);
  const result = new Uint8Array(12 + ciphertext.byteLength);
  result.set(iv);
  result.set(new Uint8Array(ciphertext), 12);
  return result;
}

export async function unseal(keyBytes, sealed, purpose) {
  const bytes = new Uint8Array(sealed);
  const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(0, 12), additionalData: encoder.encode(purpose) }, key, bytes.subarray(12));
}
