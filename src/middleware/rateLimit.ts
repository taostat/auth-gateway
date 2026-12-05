import rateLimit from '@fastify/rate-limit';
import type { FastifyInstance, FastifyServerOptions } from 'fastify';
import { config } from '../config';
import { getClientIp } from '../util/clientIp';

export async function registerRateLimit(
  server: FastifyInstance,
  trustProxy: NonNullable<FastifyServerOptions['trustProxy']> = config.trustProxy,
  trustCloudflareHeader: boolean = config.trustCloudflareHeader,
): Promise<void> {
  await server.register(rateLimit, {
    max: config.rateLimitGlobal,
    timeWindow: '1 minute',
    keyGenerator: (request) => getClientIp(request, trustProxy, trustCloudflareHeader),
  });
}
