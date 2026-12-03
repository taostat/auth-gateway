import fs from 'fs';
import crypto from 'crypto';
import { config } from '../config';

let privateKey: string;
let jwks: { keys: Jwk[] } | undefined;
let activeKid: string | undefined;
let verificationPublicKeys = new Map<string, string>();

interface Jwk {
  kty: string;
  use: 'sig';
  alg: 'RS256';
  kid: string;
  n: string;
  e: string;
}

interface KeyEntry {
  kid: string;
  publicKey: string;
  jwk: Jwk;
}

function makeKeyEntry(pem: string, setting: string): KeyEntry {
  if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(pem)) {
    throw new Error(`${setting} must contain a public key PEM, not a private key.`);
  }

  let keyObject: crypto.KeyObject;
  try {
    keyObject = crypto.createPublicKey(pem);
  } catch {
    throw new Error(`${setting} must contain a parseable RSA public key PEM.`);
  }

  if (keyObject.asymmetricKeyType !== 'rsa') {
    throw new Error(`${setting} must contain an RSA public key.`);
  }

  const modulusLength = keyObject.asymmetricKeyDetails?.modulusLength;
  if (!modulusLength || modulusLength < 2048) {
    throw new Error(`${setting} must contain an RSA public key of at least 2048 bits.`);
  }

  const jwk = keyObject.export({ format: 'jwk' }) as { kty: string; n: string; e: string };
  const thumbprint = crypto
    .createHash('sha256')
    .update(JSON.stringify({ e: jwk.e, kty: jwk.kty, n: jwk.n }))
    .digest('base64url');

  return {
    kid: thumbprint,
    publicKey: pem,
    jwk: {
      kty: jwk.kty,
      use: 'sig',
      alg: 'RS256',
      kid: thumbprint,
      n: jwk.n,
      e: jwk.e,
    },
  };
}

function parseVerificationKeyBundle(encoded: string): string[] {
  const base64 = encoded.replace(/\s/g, '');
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(base64) || !base64) {
    throw new Error(
      'RSA_VERIFICATION_PUBLIC_KEYS_BASE64 must be base64-encoded concatenated RSA public key PEM blocks.',
    );
  }

  const bundle = Buffer.from(base64, 'base64').toString('utf-8');
  if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(bundle)) {
    throw new Error('RSA_VERIFICATION_PUBLIC_KEYS_BASE64 must contain public keys only; a private key was supplied.');
  }

  const pemPattern = /-----BEGIN (PUBLIC KEY|RSA PUBLIC KEY)-----\r?\n[A-Za-z0-9+/=\r\n]+?-----END \1-----/g;
  const matches = [...bundle.matchAll(pemPattern)];
  const remaining = bundle.replace(pemPattern, '').trim();
  if (matches.length === 0 || remaining !== '') {
    throw new Error('RSA_VERIFICATION_PUBLIC_KEYS_BASE64 must contain one or more complete RSA public key PEM blocks.');
  }
  return matches.map((match) => match[0]);
}

export function loadKeys(): { privateKey: string; publicKey: string } {
  privateKey = '';
  jwks = undefined;
  activeKid = undefined;
  verificationPublicKeys = new Map();

  let loadedPrivateKey: string;
  let loadedPublicKey: string;
  let activePublicKeySetting: string;
  if (config.rsaPrivateKeyBase64 && config.rsaPublicKeyBase64) {
    loadedPrivateKey = Buffer.from(config.rsaPrivateKeyBase64, 'base64').toString('utf-8');
    loadedPublicKey = Buffer.from(config.rsaPublicKeyBase64, 'base64').toString('utf-8');
    activePublicKeySetting = 'RSA_PUBLIC_KEY_BASE64';
  } else if (config.rsaPrivateKeyPath && config.rsaPublicKeyPath) {
    loadedPrivateKey = fs.readFileSync(config.rsaPrivateKeyPath, 'utf-8');
    loadedPublicKey = fs.readFileSync(config.rsaPublicKeyPath, 'utf-8');
    activePublicKeySetting = 'RSA_PUBLIC_KEY_PATH';
  } else {
    throw new Error(
      'RSA keys not configured. Set RSA_PRIVATE_KEY_BASE64/RSA_PUBLIC_KEY_BASE64 or RSA_PRIVATE_KEY_PATH/RSA_PUBLIC_KEY_PATH',
    );
  }

  const activeEntry = makeKeyEntry(loadedPublicKey, activePublicKeySetting);
  let signingPublicKey: string;
  try {
    signingPublicKey = crypto
      .createPublicKey(crypto.createPrivateKey(loadedPrivateKey))
      .export({ format: 'pem', type: 'spki' })
      .toString();
  } catch {
    throw new Error('The configured RSA private key is not a parseable private key PEM.');
  }
  if (makeKeyEntry(signingPublicKey, 'The configured RSA private key').kid !== activeEntry.kid) {
    throw new Error(
      `${activePublicKeySetting} does not match the configured RSA private key. Set both to the same keypair.`,
    );
  }
  const entries = [activeEntry];
  if (config.rsaVerificationPublicKeysBase64) {
    for (const pem of parseVerificationKeyBundle(config.rsaVerificationPublicKeysBase64)) {
      entries.push(makeKeyEntry(pem, 'RSA_VERIFICATION_PUBLIC_KEYS_BASE64'));
    }
  }

  const keysByKid = new Map<string, string>();
  for (const entry of entries) {
    if (keysByKid.has(entry.kid)) {
      const setting = entry === activeEntry ? activePublicKeySetting : 'RSA_VERIFICATION_PUBLIC_KEYS_BASE64';
      throw new Error(`${setting} contains a duplicate key (kid ${entry.kid}).`);
    }
    keysByKid.set(entry.kid, entry.publicKey);
  }

  privateKey = loadedPrivateKey;
  activeKid = activeEntry.kid;
  jwks = { keys: entries.map((entry) => entry.jwk) };
  verificationPublicKeys = keysByKid;
  return { privateKey: loadedPrivateKey, publicKey: loadedPublicKey };
}

export function getPrivateKey(): string {
  if (!privateKey) throw new Error('Keys not loaded. Call loadKeys() first.');
  return privateKey;
}

export function getJwks(): { keys: Jwk[] } {
  if (!jwks) throw new Error('Keys not loaded. Call loadKeys() first.');
  return jwks;
}

export function getKid(): string {
  if (!activeKid) throw new Error('Keys not loaded. Call loadKeys() first.');
  return activeKid;
}

export function getVerificationPublicKey(kid: string): string {
  const key = verificationPublicKeys.get(kid);
  if (!key) throw new Error(`Unknown JWT kid: ${kid}`);
  return key;
}
