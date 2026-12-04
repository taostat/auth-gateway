import { parseTrustProxySetting } from '../config';

describe('TRUST_PROXY configuration', () => {
  test('defaults can disable proxy trust', () => {
    expect(parseTrustProxySetting('false')).toBe(false);
  });

  test('parses hop counts as Fastify hop predicates', () => {
    const trustProxy = parseTrustProxySetting('2');
    expect(typeof trustProxy).toBe('function');
    if (typeof trustProxy === 'function') {
      expect(trustProxy('10.0.0.2', 0)).toBe(true);
      expect(trustProxy('10.0.0.3', 1)).toBe(true);
      expect(trustProxy('203.0.113.1', 2)).toBe(false);
    }
  });

  test('parses a comma-separated proxy IP/CIDR list', () => {
    expect(parseTrustProxySetting('10.0.0.0/8, 192.0.2.20')).toEqual(['10.0.0.0/8', '192.0.2.20']);
  });

  test('rejects trusting every proxy', () => {
    expect(() => parseTrustProxySetting('true')).toThrow('"true" is unsafe');
  });
});
