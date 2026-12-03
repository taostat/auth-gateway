import crypto from 'crypto';
import jwt from 'jsonwebtoken';

import { config } from '../../config';
import { createAccessToken, verifyIdToken, verifyToken } from '../../crypto/jwt';
import { getJwks, getKid, getPrivateKey, loadKeys } from '../../crypto/keys';

interface TestKeyPair {
  privateKey: string;
  publicKey: string;
}

function generateRsaKeyPair(modulusLength = 2048): TestKeyPair {
  return crypto.generateKeyPairSync('rsa', {
    modulusLength,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

function encodeBundle(...pems: string[]): string {
  return Buffer.from(pems.join('\n'), 'utf-8').toString('base64');
}

function thumbprint(publicKey: string): string {
  const jwk = crypto.createPublicKey(publicKey).export({ format: 'jwk' }) as { e: string; kty: string; n: string };
  return crypto
    .createHash('sha256')
    .update(JSON.stringify({ e: jwk.e, kty: jwk.kty, n: jwk.n }))
    .digest('base64url');
}

function signToken(privateKey: string, audience: string, kid?: string, type: 'access' | 'id' = 'access'): string {
  return jwt.sign({ sub: 'rotation-test', type }, privateKey, {
    algorithm: 'RS256',
    issuer: config.jwtIssuer,
    audience,
    expiresIn: 900,
    ...(kid === undefined ? {} : { keyid: kid }),
  });
}

const initialVerificationKeys = config.rsaVerificationPublicKeysBase64;

beforeEach(() => {
  config.rsaVerificationPublicKeysBase64 = undefined;
  loadKeys();
});

afterEach(() => {
  config.rsaVerificationPublicKeysBase64 = initialVerificationKeys;
  loadKeys();
});

describe('verification-only signing keys', () => {
  test('keeps the existing active-key JWKS and kid when no additional keys are configured', () => {
    const activePublicKey = crypto.createPublicKey(getPrivateKey()).export({ format: 'pem', type: 'spki' }).toString();
    const jwk = crypto.createPublicKey(activePublicKey).export({ format: 'jwk' }) as {
      e: string;
      kty: string;
      n: string;
    };
    const expectedKid = thumbprint(activePublicKey);

    expect(getKid()).toBe(expectedKid);
    expect(getJwks()).toEqual({
      keys: [
        {
          kty: jwk.kty,
          use: 'sig',
          alg: 'RS256',
          kid: expectedKid,
          n: jwk.n,
          e: jwk.e,
        },
      ],
    });
  });

  test.each([0, 1, 2])('publishes the active key first with %i additional keys', (extraCount) => {
    const extras = Array.from({ length: extraCount }, () => generateRsaKeyPair());
    config.rsaVerificationPublicKeysBase64 = extras.length
      ? encodeBundle(...extras.map((key) => key.publicKey))
      : undefined;
    loadKeys();

    const keys = getJwks().keys;
    expect(keys).toHaveLength(extraCount + 1);
    expect(keys[0].kid).toBe(getKid());
    expect(keys.slice(1).map((key) => key.kid)).toEqual(extras.map((key) => thumbprint(key.publicKey)));
  });

  test('verifies tokens signed by a verification-only key and keeps signing with the active key', () => {
    const next = generateRsaKeyPair();
    config.rsaVerificationPublicKeysBase64 = encodeBundle(next.publicKey);
    loadKeys();

    const nextKid = thumbprint(next.publicKey);
    const accessToken = signToken(next.privateKey, config.jwtAudience, nextKid);
    expect(verifyToken(accessToken)).toMatchObject({ sub: 'rotation-test', type: 'access' });

    const idToken = signToken(next.privateKey, 'rotation-client', nextKid, 'id');
    expect(verifyIdToken(idToken, 'rotation-client')).toMatchObject({ sub: 'rotation-test', type: 'id' });

    const issuedToken = createAccessToken('active-signer', []);
    expect(jwt.decode(issuedToken, { complete: true })?.header.kid).toBe(getKid());
  });

  test.each([
    ['missing', undefined],
    ['unknown', 'unknown-key-id'],
  ])('rejects a token with a %s kid', (_label, kid) => {
    const token = signToken(getPrivateKey(), config.jwtAudience, kid);
    expect(() => verifyToken(token)).toThrow();

    const idToken = signToken(getPrivateKey(), 'rotation-client', kid);
    expect(() => verifyIdToken(idToken, 'rotation-client')).toThrow();
  });

  test('rejects a token signed by one key when its header names another', () => {
    const other = generateRsaKeyPair();
    config.rsaVerificationPublicKeysBase64 = encodeBundle(other.publicKey);
    loadKeys();

    const token = signToken(other.privateKey, config.jwtAudience, getKid());
    expect(() => verifyToken(token)).toThrow(/invalid signature/i);
  });

  test('fails startup when an additional key is not a parseable PEM', () => {
    config.rsaVerificationPublicKeysBase64 = encodeBundle('not a PEM');
    expect(() => loadKeys()).toThrow(/complete RSA public key PEM blocks/i);
  });

  test('fails startup when an additional key is not RSA', () => {
    const ecKey = crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    config.rsaVerificationPublicKeysBase64 = encodeBundle(ecKey.publicKey);
    expect(() => loadKeys()).toThrow(/must contain an RSA public key/i);
  });

  test('fails startup when a private key is supplied as verification-only material', () => {
    config.rsaVerificationPublicKeysBase64 = encodeBundle(generateRsaKeyPair().privateKey);
    expect(() => loadKeys()).toThrow(/public keys only.*private key/i);
  });

  test('fails startup when an additional RSA key is under 2048 bits', () => {
    config.rsaVerificationPublicKeysBase64 = encodeBundle(generateRsaKeyPair(1024).publicKey);
    expect(() => loadKeys()).toThrow(/at least 2048 bits/i);
  });

  test('fails startup when an additional key duplicates the active key', () => {
    const activePublicKey = crypto.createPublicKey(getPrivateKey()).export({ format: 'pem', type: 'spki' }).toString();
    config.rsaVerificationPublicKeysBase64 = encodeBundle(activePublicKey);
    expect(() => loadKeys()).toThrow(/contains a duplicate key/i);
  });

  test('fails startup when a public key is supplied as the private key', () => {
    const initialPrivateKey = config.rsaPrivateKeyBase64;
    config.rsaPrivateKeyBase64 = config.rsaPublicKeyBase64;
    try {
      expect(() => loadKeys()).toThrow(/not a parseable private key PEM/i);
    } finally {
      config.rsaPrivateKeyBase64 = initialPrivateKey;
    }
  });

  test('fails startup when the active public key does not belong to the private key', () => {
    const initialPublicKey = config.rsaPublicKeyBase64;
    config.rsaPublicKeyBase64 = Buffer.from(generateRsaKeyPair().publicKey, 'utf-8').toString('base64');
    try {
      expect(() => loadKeys()).toThrow(/does not match the configured RSA private key/i);
    } finally {
      config.rsaPublicKeyBase64 = initialPublicKey;
    }
  });
});
