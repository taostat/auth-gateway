import { createHash, randomUUID } from 'node:crypto';
import jwt from 'jsonwebtoken';
import { getKid, getPrivateKey, getVerificationPublicKey } from './keys';
import { config } from '../config';
import { AuthPurpose, JwtClaims } from '../types';

export function createAccessToken(
  address: string,
  scopes: string[],
  opts?: {
    client_id?: string | undefined;
    purpose?: AuthPurpose | undefined;
    context?: string | undefined;
    expiresIn?: number | undefined;
    hotkey?: string | null | undefined;
    coldkey?: string | null | undefined;
    evm_address?: string | null | undefined;
  },
): string {
  return jwt.sign(
    {
      sub: address,
      scope: scopes.join(' '),
      type: 'access',
      jti: randomUUID(),
      ...(opts?.client_id && { client_id: opts.client_id }),
      ...(opts?.purpose && { purpose: opts.purpose }),
      ...(opts?.context && { context: opts.context }),
      hotkey: opts?.hotkey ?? null,
      coldkey: opts?.coldkey ?? null,
      evm_address: opts?.evm_address ?? null,
    },
    getPrivateKey(),
    {
      algorithm: 'RS256',
      issuer: config.jwtIssuer,
      audience: config.jwtAudience,
      expiresIn: opts?.expiresIn ?? config.jwtAccessTokenExpiry,
      keyid: getKid(),
    },
  );
}

export function createRefreshToken(
  address: string,
  scopes: string[],
  opts?: {
    jti?: string | undefined;
    client_id?: string | undefined;
    epoch?: number | undefined;
    auth_time?: number | undefined;
    hotkey?: string | null | undefined;
    coldkey?: string | null | undefined;
    evm_address?: string | null | undefined;
  },
): string {
  return jwt.sign(
    {
      sub: address,
      scope: scopes.join(' '),
      type: 'refresh',
      jti: opts?.jti || randomUUID(),
      ...(opts?.client_id && { client_id: opts.client_id }),
      ...(opts?.epoch != null && { epoch: opts.epoch }),
      ...(opts?.auth_time != null && { auth_time: opts.auth_time }),
      hotkey: opts?.hotkey ?? null,
      coldkey: opts?.coldkey ?? null,
      evm_address: opts?.evm_address ?? null,
    },
    getPrivateKey(),
    {
      algorithm: 'RS256',
      issuer: config.jwtIssuer,
      audience: config.jwtAudience,
      expiresIn: config.jwtRefreshTokenExpiry,
      keyid: getKid(),
    },
  );
}

export function createAuthCode(
  address: string,
  scopes: string[],
  opts?: {
    client_id?: string | undefined;
    redirect_uri?: string | undefined;
    code_challenge?: string | undefined;
    code_challenge_method?: 'S256' | undefined;
    nonce?: string | undefined;
    auth_time?: number | undefined;
    hotkey?: string | null | undefined;
    coldkey?: string | null | undefined;
    evm_address?: string | null | undefined;
  },
): string {
  const codeChallengeMethod = opts?.code_challenge ? (opts.code_challenge_method ?? 'S256') : undefined;

  return jwt.sign(
    {
      sub: address,
      scope: scopes.join(' '),
      type: 'auth_code',
      jti: randomUUID(),
      ...(opts?.client_id && { client_id: opts.client_id }),
      ...(opts?.redirect_uri && { redirect_uri: opts.redirect_uri }),
      ...(opts?.code_challenge && { code_challenge: opts.code_challenge }),
      ...(codeChallengeMethod && { code_challenge_method: codeChallengeMethod }),
      ...(opts?.nonce != null && { nonce: opts.nonce }),
      ...(opts?.auth_time != null && { auth_time: opts.auth_time }),
      hotkey: opts?.hotkey ?? null,
      coldkey: opts?.coldkey ?? null,
      evm_address: opts?.evm_address ?? null,
    },
    getPrivateKey(),
    {
      algorithm: 'RS256',
      issuer: config.jwtIssuer,
      audience: config.jwtAudience,
      expiresIn: config.jwtAuthCodeExpiry,
      keyid: getKid(),
    },
  );
}

/**
 * Compute at_hash: left half of SHA-256 of the access token, base64url-encoded.
 * Per OpenID Connect Core 1.0, Section 3.1.3.6.
 */
export function computeAtHash(accessToken: string): string {
  const hash = createHash('sha256').update(accessToken).digest();
  return hash.subarray(0, hash.length / 2).toString('base64url');
}

export function createIdToken(
  address: string,
  scopes: string[],
  accessToken: string,
  opts: {
    client_id: string;
    auth_time: number;
    nonce?: string | undefined;
    expiresIn?: number | undefined;
    hotkey?: string | null | undefined;
    coldkey?: string | null | undefined;
    evm_address?: string | null | undefined;
  },
): string {
  return jwt.sign(
    {
      sub: address,
      scope: scopes.join(' '),
      type: 'id',
      at_hash: computeAtHash(accessToken),
      auth_time: opts.auth_time,
      ...(opts.nonce != null && { nonce: opts.nonce }),
      client_id: opts.client_id,
      hotkey: opts.hotkey ?? null,
      coldkey: opts.coldkey ?? null,
      evm_address: opts.evm_address ?? null,
    },
    getPrivateKey(),
    {
      algorithm: 'RS256',
      issuer: config.jwtIssuer,
      audience: opts.client_id,
      expiresIn: opts.expiresIn ?? config.jwtAccessTokenExpiry,
      keyid: getKid(),
    },
  );
}

/**
 * Verify an ID token. Unlike verifyToken, this accepts
 * the client_id as the expected audience (per OIDC spec).
 */
const CLOCK_TOLERANCE_SECONDS = 5;

function getTokenVerificationKey(token: string): string {
  const decoded = jwt.decode(token, { complete: true });
  if (!decoded) throw new Error('Invalid JWT.');
  const kid = decoded.header.kid;
  if (typeof kid !== 'string' || kid.length === 0) {
    throw new Error('JWT header is missing kid.');
  }
  return getVerificationPublicKey(kid);
}

export function verifyIdToken(token: string, clientId: string): JwtClaims {
  const decoded = jwt.verify(token, getTokenVerificationKey(token), {
    algorithms: ['RS256'],
    issuer: config.jwtIssuer,
    audience: clientId,
    clockTolerance: CLOCK_TOLERANCE_SECONDS,
  });
  return decoded as JwtClaims;
}

export function verifyToken(token: string): JwtClaims {
  const decoded = jwt.verify(token, getTokenVerificationKey(token), {
    algorithms: ['RS256'],
    issuer: config.jwtIssuer,
    audience: config.jwtAudience,
    clockTolerance: CLOCK_TOLERANCE_SECONDS,
  });
  return decoded as JwtClaims;
}
