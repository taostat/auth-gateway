import Fastify, { FastifyInstance, FastifyServerOptions } from 'fastify';
import { registerRateLimit } from '../../middleware/rateLimit';
import { parseTrustProxySetting } from '../../config';

const trustedProxies = ['10.0.0.0/8'];

async function buildRateLimitedApp(
  trustProxy: NonNullable<FastifyServerOptions['trustProxy']>,
  routeMax = 2,
  trustCloudflareHeader = false,
): Promise<FastifyInstance> {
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

  test('ignores CF-Connecting-IP from an untrusted socket peer even when enabled', async () => {
    const app = await buildRateLimitedApp(trustedProxies, 2, true);
    try {
      const send = (cloudflareIp: string) =>
        app.inject({
          method: 'POST',
          url,
          remoteAddress: '203.0.113.20',
          headers: { 'cf-connecting-ip': cloudflareIp },
        });

      expect((await send('198.51.100.10')).statusCode).toBe(200);
      expect((await send('198.51.100.11')).statusCode).toBe(200);
      expect((await send('198.51.100.12')).statusCode).toBe(429);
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
    for (let i = 0; i < 30; i++) {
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
    for (let i = 0; i < 30; i++) {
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

test('supports a configured trusted proxy hop count for CF-Connecting-IP', async () => {
  const app = await buildRateLimitedApp(parseTrustProxySetting('1'), 1, true);
  try {
    const first = await app.inject({
      method: 'POST',
      url: '/v1/auth/challenge',
      remoteAddress: '10.0.0.2',
      headers: { 'cf-connecting-ip': '198.51.100.10' },
    });
    const second = await app.inject({
      method: 'POST',
      url: '/v1/auth/challenge',
      remoteAddress: '10.0.0.2',
      headers: { 'cf-connecting-ip': '198.51.100.11' },
    });
    expect(first.statusCode).toBe(200);
    expect(second.statusCode).toBe(200);
  } finally {
    await app.close();
  }
});
