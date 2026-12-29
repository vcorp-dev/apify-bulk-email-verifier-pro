import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
    assertSafeMxHostname,
    isDisallowedIp,
    resolveAndAssertSafeMxHost,
} from '../src/ssrf.js';
import { SsrfBlockedError } from '../src/errors.js';

describe('SSRF Guard for MX resolution & SMTP probing', () => {
    it('blocks RFC1918, loopback, link-local/metadata, CGNAT, NAT64, IPv4-mapped, multicast, and ambiguous numeric hosts', () => {
        const blocked = [
            '127.0.0.1',
            '127.255.255.254',
            '0.0.0.0',
            '10.0.0.1',
            '172.16.0.1',
            '172.31.255.254',
            '192.168.1.1',
            '169.254.169.254',
            '100.64.0.1',
            '192.0.2.1',
            '224.0.0.1',
            '255.255.255.255',
            '::1',
            '::',
            '::ffff:127.0.0.1',
            '::ffff:169.254.169.254',
            '::ffff:10.0.0.5',
            '64:ff9b::1.2.3.4',
            '64:ff9b:1::1',
            'fc00::1',
            'fd00::1',
            'fe80::1',
            'ff02::1',
            '2001:2::1', // RFC 5180 benchmarking
            '2001:10::1', // RFC 4843 ORCHID
            '2001:20::1', // RFC 7343 ORCHIDv2
            '0177.0.0.1', // octal leading zero rejected
            'fe80::1%eth0', // zone id rejected
        ];

        for (const ip of blocked) {
            assert.equal(isDisallowedIp(ip), true, `Expected IP to be blocked: ${ip}`);
        }
    });

    it('allows global unicast public IPv4 and IPv6 addresses', () => {
        const allowed = [
            '8.8.8.8',
            '1.1.1.1',
            '93.184.216.34',
            '142.250.190.46',
            '2606:2800:220:1:248:1893:25c8:1946',
            '2001:4860:4860::8888',
        ];
        for (const ip of allowed) {
            assert.equal(isDisallowedIp(ip), false, `Expected public IP to be allowed: ${ip}`);
        }
    });

    it('blocks restricted hostnames and numeric obfuscated MX hosts', () => {
        for (const h of ['localhost', 'metadata.google.internal', 'foo.local', 'bar.internal', '0x7f000001', '2130706433', '127.1']) {
            assert.throws(() => assertSafeMxHostname(h), SsrfBlockedError, `Expected hostname blocked: ${h}`);
        }
    });

    it('blocks MX host when ANY resolved address is private (mixed-DNS SSRF)', async () => {
        await assert.rejects(
            () => resolveAndAssertSafeMxHost('mx.evil.example', {
                dnsLookup: async () => [
                    { address: '93.184.216.34', family: 4 },
                    { address: '169.254.169.254', family: 4 },
                ],
            }),
            SsrfBlockedError,
        );
    });

    it('returns pinned public IPv4 when all resolved addresses are public', async () => {
        const pinned = await resolveAndAssertSafeMxHost('aspmx.l.google.com', {
            dnsLookup: async () => [
                { address: '2607:f8b0:4004:c1b::1a', family: 6 },
                { address: '142.250.105.26', family: 4 },
            ],
        });
        assert.equal(pinned.pinnedAddress, '142.250.105.26');
        assert.equal(pinned.pinnedFamily, 4);
    });

    it('aborts MX resolution via AbortSignal and swallows late rejections cleanly', async () => {
        const controller = new AbortController();
        setTimeout(() => controller.abort(), 5);
        await assert.rejects(
            () => resolveAndAssertSafeMxHost('slow-mx.example', {
                timeoutMs: 5_000,
                signal: controller.signal,
                dnsLookup: () => new Promise((_, reject) => {
                    setTimeout(() => reject(new Error('late reject')), 30);
                }),
            }),
            SsrfBlockedError,
        );
        await new Promise((r) => setTimeout(r, 50));
    });
});
