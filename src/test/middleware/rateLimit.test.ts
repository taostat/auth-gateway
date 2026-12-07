import Fastify, { FastifyInstance, FastifyServerOptions } from 'fastify';
import { registerRateLimit } from '../../middleware/rateLimit';
import { config, parseTrustProxySetting, validateCloudflareHeaderTrust } from '../../config';

const trustedProxies = ['10.0.0.0/8'];

async function buildRateLimitedApp(
  trustProxy: NonNullable<FastifyServerOptions['trustProxy']>,
  routeMax = 2,
  trustCloudflareHeader = false,
): Promise<FastifyInstance> {
  validateCloudflareHeaderTrust(trustProxy, trustCloudflareHeader);
  const app = Fastify({ logger: false, trustProxy });
  await registerRateLimit(app, trustProxy, trustCloudflareHeader);
  for (const url of ['/v1/auth/challenge', '/v1/auth/verify']) {
    app.post(url, { config: { rateLimit: { max: routeMax, timeWindow: '1 minute' } } }, async (_request, reply) =>
      reply.code(200).send({ ok: true }),
    );
  }
  app.get('/global', async (_request, reply) => reply.code(200).send({ ok: true }));
  await app.ready();
  return app;
}

describe.each(['/v1/auth/challenge', '/v1/auth/verify'])('rate limit client IP selection for %s', (url) => {
  test('uses the socket IP when proxy trust is disabled', async () => {
    const app = await buildRateLimitedApp(false, 1);
    try {
      const send = (remoteAddress: string, forwardedIp: string) =>
        app.inject({
          method: 'POST',
          url,
          remoteAddress,
          headers: { 'x-forwarded-for': forwardedIp },
        });

      expect((await send('198.51.100.10', '203.0.113.1')).statusCode).toBe(200);
      expect((await send('198.51.100.10', '203.0.113.2')).statusCode).toBe(429);
      expect((await send('198.51.100.11', '203.0.113.2')).statusCode).toBe(200);
    } finally {
      await app.close();
    }
  });

  test('does not split the per-IP bucket by body client_id', async () => {
    const app = await buildRateLimitedApp(false, 2);
    try {
      const send = (clientId: string) =>
        app.inject({
          method: 'POST',
          url,
          remoteAddress: '198.51.100.10',
          payload: { client_id: clientId },
        });

      expect((await send('client-a')).statusCode).toBe(200);
      expect((await send('client-b')).statusCode).toBe(200);
      expect((await send('client-c')).statusCode).toBe(429);
    } finally {
      await app.close();
    }
  });

  test('uses Cloudflare client IP and ignores forged X-Forwarded-For values', async () => {
    const app = await buildRateLimitedApp(trustedProxies, 2, true);
    try {
      const send = (cloudflareIp: string, forwardedIp: string) =>
        app.inject({
          method: 'POST',
          url,
          remoteAddress: '10.0.0.2',
          headers: {
            'cf-connecting-ip': cloudflareIp,
            'x-forwarded-for': forwardedIp,
          },
        });

      expect((await send('198.51.100.10', '203.0.113.1')).statusCode).toBe(200);
      expect((await send('198.51.100.10', '203.0.113.2')).statusCode).toBe(200);
      expect((await send('198.51.100.10', '203.0.113.3')).statusCode).toBe(429);
      expect((await send('198.51.100.11', '203.0.113.3')).statusCode).toBe(200);
    } finally {
      await app.close();
    }
  });

  test('uses Fastify proxy-resolved IP when CF-Connecting-IP is missing', async () => {
    const app = await buildRateLimitedApp(trustedProxies);
    try {
      const send = (forwardedIp: string, remoteAddress = '10.0.0.2') =>
        app.inject({
          method: 'POST',
          url,
          remoteAddress,
          headers: { 'x-forwarded-for': forwardedIp },
        });

      expect((await send('198.51.100.10')).statusCode).toBe(200);
      expect((await send('198.51.100.10')).statusCode).toBe(200);
      expect((await send('198.51.100.10')).statusCode).toBe(429);
      expect((await send('198.51.100.11')).statusCode).toBe(200);
    } finally {
      await app.close();
    }
  });

  test('stops at the first untrusted hop in a multi-hop X-Forwarded-For chain', async () => {
    const app = await buildRateLimitedApp(['10.0.0.0/8', '192.0.2.20'], 2);
    try {
      const send = (clientSuppliedIp: string, clientIp = '198.51.100.10') =>
        app.inject({
          method: 'POST',
          url,
          remoteAddress: '10.0.0.2',
          headers: {
            'x-forwarded-for': `${clientSuppliedIp}, ${clientIp}, 192.0.2.20`,
          },
        });

      expect((await send('203.0.113.1')).statusCode).toBe(200);
      expect((await send('203.0.113.2')).statusCode).toBe(200);
      expect((await send('203.0.113.3')).statusCode).toBe(429);
      expect((await send('203.0.113.1', '198.51.100.11')).statusCode).toBe(200);
    } finally {
      await app.close();
    }
  });

  test('resolves a multi-entry X-Forwarded-For chain using a trusted hop count', async () => {
    const app = await buildRateLimitedApp(parseTrustProxySetting('1'), 2);
    try {
      const send = (clientSuppliedIp: string, clientIp = '198.51.100.10') =>
        app.inject({
          method: 'POST',
          url,
          remoteAddress: '10.0.0.2',
          headers: {
            'x-forwarded-for': `${clientSuppliedIp}, ${clientIp}`,
          },
        });

      expect((await send('203.0.113.1')).statusCode).toBe(200);
      expect((await send('203.0.113.2')).statusCode).toBe(200);
      expect((await send('203.0.113.3')).statusCode).toBe(429);
      expect((await send('203.0.113.1', '198.51.100.11')).statusCode).toBe(200);
    } finally {
      await app.close();
    }
  });

  test('ignores forged CF-Connecting-IP from an ordinary trusted proxy when the flag is off', async () => {
    const app = await buildRateLimitedApp(trustedProxies);
    try {
      const send = (cloudflareIp: string) =>
        app.inject({
          method: 'POST',
          url,
          remoteAddress: '10.0.0.2',
          headers: {
            'cf-connecting-ip': cloudflareIp,
            'x-forwarded-for': '198.51.100.10',
          },
        });

      expect((await send('198.51.100.10')).statusCode).toBe(200);
      expect((await send('198.51.100.11')).statusCode).toBe(200);
      expect((await send('198.51.100.12')).statusCode).toBe(429);
    } finally {
      await app.close();
    }
  });

  test('uses CF-Connecting-IP only for peers inside the configured CIDR list', async () => {
    const app = await buildRateLimitedApp(trustedProxies, 1, true);
    try {
      const send = (remoteAddress: string, cloudflareIp: string) =>
        app.inject({
          method: 'POST',
          url,
          remoteAddress,
          headers: { 'cf-connecting-ip': cloudflareIp },
        });

      expect((await send('10.0.0.2', '198.51.100.10')).statusCode).toBe(200);
      expect((await send('203.0.113.20', '198.51.100.10')).statusCode).toBe(200);
      expect((await send('203.0.113.20', '198.51.100.11')).statusCode).toBe(429);
    } finally {
      await app.close();
    }
  });

  test('rejects invalid CF-Connecting-IP values and uses the proxy-resolved IP', async () => {
    const app = await buildRateLimitedApp(trustedProxies, 2, true);
    try {
      const send = (cloudflareIp: string) =>
        app.inject({
          method: 'POST',
          url,
          remoteAddress: '10.0.0.2',
          headers: {
            'cf-connecting-ip': cloudflareIp,
            'x-forwarded-for': '198.51.100.10',
          },
        });

      expect((await send('not-an-ip')).statusCode).toBe(200);
      expect((await send('203.0.113.1:8080')).statusCode).toBe(200);
      expect((await send('invalid-again')).statusCode).toBe(429);
    } finally {
      await app.close();
    }
  });
});

test('global rate limits use Fastify proxy-resolved IP instead of forged X-Forwarded-For values', async () => {
  const app = await buildRateLimitedApp(trustedProxies);
  try {
    for (let i = 0; i < config.rateLimitGlobal; i++) {
      const response = await app.inject({
        method: 'GET',
        url: '/global',
        remoteAddress: '203.0.113.20',
        headers: { 'x-forwarded-for': `198.51.100.${i + 1}` },
      });
      expect(response.statusCode).toBe(200);
    }

    const exhausted = await app.inject({
      method: 'GET',
      url: '/global',
      remoteAddress: '203.0.113.20',
      headers: { 'x-forwarded-for': '203.0.113.99' },
    });
    expect(exhausted.statusCode).toBe(429);

    const otherPeer = await app.inject({
      method: 'GET',
      url: '/global',
      remoteAddress: '203.0.113.21',
      headers: { 'x-forwarded-for': '203.0.113.99' },
    });
    expect(otherPeer.statusCode).toBe(200);
  } finally {
    await app.close();
  }
});

test('global rate limits distinguish trusted Cloudflare client addresses', async () => {
  const app = await buildRateLimitedApp(trustedProxies, 2, true);
  try {
    for (let i = 0; i < config.rateLimitGlobal; i++) {
      const response = await app.inject({
        method: 'GET',
        url: '/global',
        remoteAddress: '10.0.0.2',
        headers: {
          'cf-connecting-ip': '198.51.100.10',
          'x-forwarded-for': `203.0.113.${i + 1}`,
        },
      });
      expect(response.statusCode).toBe(200);
    }

    const exhausted = await app.inject({
      method: 'GET',
      url: '/global',
      remoteAddress: '10.0.0.2',
      headers: {
        'cf-connecting-ip': '198.51.100.10',
        'x-forwarded-for': '203.0.113.99',
      },
    });
    expect(exhausted.statusCode).toBe(429);

    const otherClient = await app.inject({
      method: 'GET',
      url: '/global',
      remoteAddress: '10.0.0.2',
      headers: {
        'cf-connecting-ip': '198.51.100.11',
        'x-forwarded-for': '203.0.113.99',
      },
    });
    expect(otherClient.statusCode).toBe(200);
  } finally {
    await app.close();
  }
});

test('rejects enabling the Cloudflare header with hop-count or boolean proxy trust', () => {
  expect(() => validateCloudflareHeaderTrust(parseTrustProxySetting('1'), true)).toThrow(
    'requires TRUST_PROXY to be an explicit IP/CIDR list',
  );
  expect(() => validateCloudflareHeaderTrust(false, true)).toThrow(
    'requires TRUST_PROXY to be an explicit IP/CIDR list',
  );
});
