import { isIP } from 'node:net';
import dotenv from 'dotenv';
import type { FastifyServerOptions } from 'fastify';
dotenv.config({ quiet: process.env['NODE_ENV'] === 'test' });

type TrustProxySetting = NonNullable<FastifyServerOptions['trustProxy']>;

function optionalEnv(name: string, defaultValue: string): string {
  const value = process.env[name];
  return value !== undefined && value !== '' ? value : defaultValue;
}

function intEnv(name: string, defaultValue: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return defaultValue;
  const parsed = parseInt(raw, 10);
  if (isNaN(parsed)) throw new Error(`Invalid integer for ${name}: "${raw}"`);
  return parsed;
}

function normalizeUrl(value: string): string {
  return value.replace(/\/+$/, '');
}

export function parseBooleanSetting(raw: string | undefined, name: string, defaultValue: boolean): boolean {
  if (raw === undefined || raw === '') return defaultValue;

  const trimmed = raw.trim();
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  throw new Error(`${name} must be "true" or "false", received "${raw}".`);
}

export function parseTrustProxySetting(raw: string, name = 'TRUST_PROXY'): TrustProxySetting {
  const trimmed = raw.trim();
  if (trimmed === 'false') return false;
  if (trimmed === 'true') {
    throw new Error(`${name}: "true" is unsafe — set a trusted proxy hop count or comma-separated proxy IPs/CIDRs.`);
  }
  if (/^-?\d+$/.test(trimmed)) {
    const hops = Number(trimmed);
    if (!Number.isSafeInteger(hops) || hops < 0) {
      throw new Error(`${name}: hop count must be a non-negative safe integer.`);
    }
    return (_address, hop) => hop < hops;
  }

  const proxies = trimmed.split(',').map((entry) => entry.trim());
  if (proxies.some((entry) => entry === '')) {
    throw new Error(`${name}: provide a hop count or a comma-separated list of trusted proxy IPs/CIDRs.`);
  }
  return proxies.length === 1 ? proxies[0]! : proxies;
}

function trustProxyEnv(name: string, defaultValue: TrustProxySetting): TrustProxySetting {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return defaultValue;
  return parseTrustProxySetting(raw, name);
}

function isExplicitProxyIpOrCidr(proxy: string): boolean {
  const [address, prefix, ...extra] = proxy.split('/');
  if (extra.length > 0 || !address) return false;

  const family = isIP(address);
  if (family === 0) return false;
  if (prefix === undefined) return true;
  if (!/^\d+$/.test(prefix)) return false;

  const prefixLength = Number(prefix);
  return prefixLength <= (family === 4 ? 32 : 128);
}

export function validateCloudflareHeaderTrust(trustProxy: TrustProxySetting, enabled: boolean): void {
  if (!enabled) return;

  const proxyRanges = typeof trustProxy === 'string' ? [trustProxy] : Array.isArray(trustProxy) ? trustProxy : null;
  if (!proxyRanges?.length || !proxyRanges.every(isExplicitProxyIpOrCidr)) {
    throw new Error(
      'TRUST_CLOUDFLARE_HEADER=true requires TRUST_PROXY to be an explicit IP/CIDR list; hop counts and boolean settings are not allowed.',
    );
  }
}

const network = optionalEnv('NETWORK', 'mainnet');
if (network !== 'mainnet' && network !== 'testnet') {
  throw new Error(`Invalid NETWORK value: "${network}". Must be "mainnet" or "testnet".`);
}

const isTestnet = network === 'testnet';
const subtensorDefault = isTestnet
  ? 'wss://test.finney.opentensor.ai:443'
  : 'wss://entrypoint-finney.opentensor.ai:443';

const publicUrl = normalizeUrl(optionalEnv('PUBLIC_URL', 'http://localhost:3000'));

export const config = {
  version: optionalEnv('APP_VERSION', typeof __APP_VERSION__ !== 'undefined' ? __APP_VERSION__ : 'dev'),
  port: intEnv('PORT', 3000),
  host: optionalEnv('HOST', '0.0.0.0'),
  nodeEnv: optionalEnv('NODE_ENV', 'development'),
  trustProxy: trustProxyEnv('TRUST_PROXY', false),
  trustCloudflareHeader: parseBooleanSetting(process.env['TRUST_CLOUDFLARE_HEADER'], 'TRUST_CLOUDFLARE_HEADER', false),

  // Network
  network: network as 'mainnet' | 'testnet',
  isTestnet,

  // RSA Keys - support both file path and base64
  rsaPrivateKeyPath: process.env['RSA_PRIVATE_KEY_PATH'] || undefined,
  rsaPublicKeyPath: process.env['RSA_PUBLIC_KEY_PATH'] || undefined,
  rsaPrivateKeyBase64: process.env['RSA_PRIVATE_KEY_BASE64'] || undefined,
  rsaPublicKeyBase64: process.env['RSA_PUBLIC_KEY_BASE64'] || undefined,
  rsaVerificationPublicKeysBase64: process.env['RSA_VERIFICATION_PUBLIC_KEYS_BASE64'] || undefined,

  // JWT
  jwtIssuer: normalizeUrl(optionalEnv('JWT_ISSUER', publicUrl)),
  jwtAudience: optionalEnv('JWT_AUDIENCE', 'bittensor-apps'),
  jwtAccessTokenExpiry: intEnv('JWT_ACCESS_TOKEN_EXPIRY', 900),
  jwtRefreshTokenExpiry: intEnv('JWT_REFRESH_TOKEN_EXPIRY', 86400),
  jwtAuthCodeExpiry: intEnv('JWT_AUTH_CODE_EXPIRY', 30),

  // Subtensor
  subtensorWsUrl: optionalEnv('SUBTENSOR_WS_URL', subtensorDefault),
  subtensorBlockTime: intEnv('SUBTENSOR_BLOCK_TIME', 12),
  subtensorQueryTimeout: intEnv('SUBTENSOR_QUERY_TIMEOUT_MS', 10000),

  // Taostats API (fallback + indexed data scopes)
  taostatsApiUrl: optionalEnv('TAOSTATS_API_URL', 'https://api.taostats.io'),
  taostatsApiKey: process.env['TAOSTATS_API_KEY'] || undefined,

  // Challenge
  challengeTtlSeconds: intEnv('CHALLENGE_TTL_SECONDS', 120),

  // Device Code Flow
  deviceCodeTtlSeconds: intEnv('DEVICE_CODE_TTL_SECONDS', 300),
  deviceCodePollInterval: intEnv('DEVICE_CODE_POLL_INTERVAL', 5),
  verificationUri: optionalEnv('VERIFICATION_URI', `${publicUrl}/v1/device/verify`),

  // Rate Limits
  rateLimitGlobal: intEnv('RATE_LIMIT_GLOBAL', 30),
  rateLimitChallenge: intEnv('RATE_LIMIT_CHALLENGE', 5),

  // Database
  databaseUrl: optionalEnv('DATABASE_URL', 'postgresql://localhost:5432/auth_gateway'),

  // Admin API
  adminApiKey: process.env['ADMIN_API_KEY'] || undefined,
  adminPort: intEnv('ADMIN_PORT', 0) || undefined,

  // Migrations
  runMigrations: optionalEnv('RUN_MIGRATIONS', 'true') === 'true',

  // Public URL (for OIDC discovery)
  publicUrl,

  // Demo mode
  demoMode: optionalEnv('DEMO_MODE', 'false') === 'true',

  // Wallet banner
  walletBannerUrl: optionalEnv(
    'WALLET_BANNER_URL',
    'https://chromewebstore.google.com/detail/taostats-wallet/khdnjjgidjjbjpececegbfglalchffpo',
  ),

  // Request limits
  jsonBodyLimitBytes: intEnv('JSON_BODY_LIMIT_BYTES', 65536),

  // Metrics + event log
  metricsPort: intEnv('METRICS_PORT', 3002),
  enableEventLog: optionalEnv('ENABLE_EVENT_LOG', 'true') === 'true',
  eventLogRetentionDays: intEnv('EVENT_LOG_RETENTION_DAYS', 30),
};

validateCloudflareHeaderTrust(config.trustProxy, config.trustCloudflareHeader);

// Production safety checks
if (config.nodeEnv === 'production' && config.isTestnet) {
  console.warn('⚠ WARNING: Running testnet configuration in production environment');
}

if (config.nodeEnv === 'production' && !config.adminApiKey) {
  throw new Error('ADMIN_API_KEY must be set in production');
}

if (config.nodeEnv === 'production' && !process.env['DATABASE_URL']) {
  throw new Error('DATABASE_URL must be set in production');
}

if (config.nodeEnv === 'production') {
  const jwtIssuer = new URL(config.jwtIssuer);
  const isIssuerLocalhost = jwtIssuer.hostname === 'localhost' || jwtIssuer.hostname === '127.0.0.1';
  if (jwtIssuer.protocol !== 'https:' && !isIssuerLocalhost) {
    throw new Error('JWT_ISSUER must use HTTPS in production');
  }

  const verificationUrl = new URL(config.verificationUri);
  const isLocalhost = verificationUrl.hostname === 'localhost' || verificationUrl.hostname === '127.0.0.1';
  if (verificationUrl.protocol !== 'https:' && !isLocalhost) {
    throw new Error('VERIFICATION_URI must use HTTPS in production');
  }

  const publicUrl = new URL(config.publicUrl);
  const isPublicLocalhost = publicUrl.hostname === 'localhost' || publicUrl.hostname === '127.0.0.1';
  if (publicUrl.protocol !== 'https:' && !isPublicLocalhost) {
    throw new Error('PUBLIC_URL must use HTTPS in production');
  }

  if (config.jwtIssuer !== config.publicUrl) {
    throw new Error('JWT_ISSUER must match PUBLIC_URL in production for OIDC consistency');
  }
}
