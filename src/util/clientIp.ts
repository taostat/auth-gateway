import { isIP } from 'node:net';
import proxyAddr from '@fastify/proxy-addr';
import type { FastifyRequest, FastifyServerOptions } from 'fastify';
import { config } from '../config';

type TrustProxySetting = NonNullable<FastifyServerOptions['trustProxy']>;

const trustedPeerMatchers = new Map<TrustProxySetting, (address: string) => boolean>();

function trustedPeerMatcher(trustProxy: TrustProxySetting): (address: string) => boolean {
  const cached = trustedPeerMatchers.get(trustProxy);
  if (cached) return cached;

  let matcher: (address: string) => boolean;
  if (typeof trustProxy === 'function') {
    matcher = (address) => trustProxy(address, 0);
  } else if (trustProxy === false || trustProxy === true) {
    // `true` is rejected by config parsing; keep it fail-closed if supplied by another caller.
    matcher = () => false;
  } else {
    const ranges = typeof trustProxy === 'string' ? [trustProxy] : trustProxy;
    const compiled = proxyAddr.compile(ranges);
    matcher = (address) => compiled(address, 0);
  }

  trustedPeerMatchers.set(trustProxy, matcher);
  return matcher;
}

/**
 * Use Cloudflare's client address only when explicitly enabled and the immediate
 * socket peer is trusted. Otherwise use Fastify's proxy-resolved request.ip.
 */
export function getClientIp(
  request: FastifyRequest,
  trustProxy: TrustProxySetting = config.trustProxy,
  trustCloudflareHeader: boolean = config.trustCloudflareHeader,
): string {
  const peer = request.raw.socket.remoteAddress;

  const cloudflareIp = request.headers['cf-connecting-ip'];
  if (trustCloudflareHeader && peer && trustedPeerMatcher(trustProxy)(peer) && typeof cloudflareIp === 'string') {
    const candidate = cloudflareIp.trim();
    if (isIP(candidate)) return candidate.toLowerCase();
  }

  return request.ip || peer?.toLowerCase() || 'unknown';
}
