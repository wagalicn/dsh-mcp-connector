/**
 * Fork tests: intranet allowlist / custom CA network policy.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

import {
  parseIntranetEntry,
  configureIntranetPolicy,
  resetIntranetPolicy,
  isIntranetHostAllowlisted,
  isPlainHttpAllowedByPolicy,
} from '../lib/intranet-policy.js';
import { assertSafeUrl, assertConnectionUrl, assertPublicInstallUrl, assertPublicServerUrl } from '../lib/util.js';
import { publicFetch } from '../lib/public-egress.js';
import { Config } from '../lib/index.js';

test('parseIntranetEntry accepts hostnames, suffixes, private CIDRs and literals', () => {
  assert.deepEqual(parseIntranetEntry('mcp.corp.example'), { kind: 'host', host: 'mcp.corp.example' });
  assert.deepEqual(parseIntranetEntry('*.corp.example'), { kind: 'suffix', suffix: '.corp.example' });
  assert.deepEqual(parseIntranetEntry('.corp.example'), { kind: 'suffix', suffix: '.corp.example' });
  const cidr = parseIntranetEntry('10.20.0.0/16');
  assert.equal(cidr?.kind, 'cidr');
  assert.equal(cidr?.prefix, 16);
  const literal = parseIntranetEntry('192.168.1.23');
  assert.equal(literal?.kind, 'cidr');
  assert.equal(literal?.prefix, 32);
  assert.equal(parseIntranetEntry('fd12:3456::/32')?.kind, 'cidr');
  assert.equal(parseIntranetEntry('::1')?.prefix, 128);
});

test('parseIntranetEntry rejects public ranges, metadata, link-local and malformed entries', () => {
  for (const raw of [
    '', ' ', '8.8.8.8/24', '10.0.0.0/7', '0.0.0.0/8', '169.254.169.254',
    '169.254.0.0/16', 'fe80::/10', 'metadata.google.internal', 'fd00:ec2::254',
    '192.168.1.1/33', 'not a host', '*.', '*.com',
  ]) {
    assert.equal(parseIntranetEntry(raw), null, raw);
  }
});

test('allowlist relaxes URL validation for listed hosts but not others', (t) => {
  t.after(() => resetIntranetPolicy());
  const result = configureIntranetPolicy({
    allowlist: ['mcp.corp.example', '*.internal.example', '10.20.0.0/16', '192.168.1.23'],
  });
  assert.deepEqual(result.errors, []);

  assert.doesNotThrow(() => assertConnectionUrl('http://mcp.corp.example/mcp'));
  assert.doesNotThrow(() => assertSafeUrl('http://mcp.corp.example/mcp'));
  assert.doesNotThrow(() => assertPublicInstallUrl('http://mcp.corp.example/catalog.json'));
  assert.doesNotThrow(() => assertPublicServerUrl('http://mcp.corp.example/mcp'));
  assert.doesNotThrow(() => assertPublicServerUrl('https://10.20.5.6:8443/mcp'));
  assert.throws(() => assertPublicServerUrl('http://10.99.1.1/mcp'));
  assert.doesNotThrow(() => assertConnectionUrl('http://a.b.internal.example/sse'));
  assert.doesNotThrow(() => assertConnectionUrl('http://10.20.5.6:8080/mcp'));
  assert.doesNotThrow(() => assertConnectionUrl('http://192.168.1.23/mcp'));
  assert.equal(isIntranetHostAllowlisted('mcp.corp.example'), true);
  assert.equal(isIntranetHostAllowlisted('evilcorp.example'), false);

  // Unlisted internal hosts / public HTTP stay rejected.
  assert.throws(() => assertConnectionUrl('http://other.corp.example/mcp'));
  assert.throws(() => assertSafeUrl('http://other.corp.example/mcp'));
  assert.throws(() => assertConnectionUrl('http://10.21.5.7/mcp'), (error) => error.code === 'INSECURE_PRIVATE_NETWORK_REQUIRES_CONFIRMATION');
  assert.throws(() => assertConnectionUrl('http://8.8.8.8/mcp'));
  assert.throws(() => assertConnectionUrl('http://169.254.169.254/latest'));
  // Existing behaviour: HTTPS to internal host names is allowed without a policy entry.
  assert.doesNotThrow(() => assertConnectionUrl('https://other.corp.example/mcp'));
  assert.equal(isPlainHttpAllowedByPolicy('https://mcp.corp.example/mcp'), false);
});

test('invalid allowlist entries are reported, not installed', (t) => {
  t.after(() => resetIntranetPolicy());
  const result = configureIntranetPolicy({ allowlist: ['10.20.0.0/16', '8.8.8.8/24', '169.254.169.254'] });
  assert.equal(result.errors.length, 2);
  assert.equal(isIntranetHostAllowlisted('10.20.5.6'), true);
  assert.equal(isPlainHttpAllowedByPolicy('http://169.254.169.254/latest'), false);
});

test('policy resets back to default-deny', (t) => {
  t.after(() => resetIntranetPolicy());
  configureIntranetPolicy({ allowlist: ['mcp.corp.example'] });
  assert.doesNotThrow(() => assertConnectionUrl('http://mcp.corp.example/mcp'));
  resetIntranetPolicy();
  assert.throws(() => assertConnectionUrl('http://mcp.corp.example/mcp'));
});

test('constrained public fetch accepts a listed intranet HTTP target and rejects unlisted ones', async (t) => {
  t.after(() => resetIntranetPolicy());
  const server = http.createServer((_request, response) => {
    response.writeHead(200, { 'content-type': 'text/plain' });
    response.end('ok');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const { port } = server.address();
  const url = `http://127.0.0.1:${port}/mcp`;

  // Default policy rejects loopback HTTP on the remote egress channel.
  await assert.rejects(() => publicFetch(url, { method: 'POST' }));

  configureIntranetPolicy({ allowlist: ['127.0.0.1'] });
  const response = await publicFetch(url, { method: 'POST' });
  assert.equal(response.status, 200);
  assert.equal(await response.text(), 'ok');

  // A different private literal is still rejected.
  await assert.rejects(() => publicFetch(`http://127.0.0.2:${port}/mcp`, { method: 'POST' }));
});

test('Config exposes the fork fields with safe defaults', () => {
  const defaults = Config({});
  assert.deepEqual(defaults.intranetAllowlist, []);
  assert.deepEqual(defaults.intranetCaCertFiles, []);
  assert.equal(defaults.proxyUrl, '');
  const custom = Config({ intranetAllowlist: ['mcp.corp.example'], proxyUrl: 'http://proxy.corp.example:8080' });
  assert.deepEqual(custom.intranetAllowlist, ['mcp.corp.example']);
  assert.equal(custom.proxyUrl, 'http://proxy.corp.example:8080');
});
