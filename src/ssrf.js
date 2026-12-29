import dns from 'node:dns/promises';
import net from 'node:net';
import { SsrfBlockedError } from './errors.js';

export const DNS_LOOKUP_TIMEOUT_MS = 4_000;

const BLOCKED_EXACT_HOSTNAMES = new Set([
    'localhost',
    'localhost.localdomain',
    'ip6-localhost',
    'ip6-loopback',
    'metadata',
    'metadata.google.internal',
    'metadata.goog',
    'metadata.azure.com',
    'instance-data',
]);

const BLOCKED_SUFFIX_HOSTNAMES = [
    '.localhost',
    '.local',
    '.internal',
    '.home.arpa',
    '.localdomain',
    '.invalid',
];

/**
 * Races `promise` against a timeout and optional `AbortSignal`.
 * Always attaches `.catch(() => {})` before racing so late rejections after
 * timeout/abort never trigger Node 22 unhandledRejection crashes.
 *
 * @template T
 * @param {Promise<T>} promise
 * @param {{ timeoutMs: number, signal?: AbortSignal, label: string, onCancel?: () => void }} opts
 * @returns {Promise<T>}
 */
function withAbortAndTimeout(promise, opts) {
    const { timeoutMs, signal, label, onCancel } = opts;

    // Prevent late unhandledRejection if promise rejects after race settles.
    promise.catch(() => {});

    if (signal?.aborted) {
        onCancel?.();
        const err = new Error(`${label} aborted`);
        err.code = 'ABORT_ERR';
        return Promise.reject(err);
    }

    let timer;
    let onAbort;

    const timeoutPromise = new Promise((_, reject) => {
        timer = setTimeout(() => {
            onCancel?.();
            const err = new Error(`${label} timed out after ${timeoutMs}ms`);
            err.code = 'ETIMEDOUT';
            reject(err);
        }, timeoutMs);
    });

    const racers = [promise, timeoutPromise];

    if (signal) {
        const abortPromise = new Promise((_, reject) => {
            onAbort = () => {
                onCancel?.();
                const err = new Error(`${label} aborted`);
                err.code = 'ABORT_ERR';
                reject(err);
            };
            signal.addEventListener('abort', onAbort, { once: true });
        });
        racers.push(abortPromise);
    }

    return Promise.race(racers).finally(() => {
        clearTimeout(timer);
        if (signal && onAbort) {
            signal.removeEventListener('abort', onAbort);
        }
    });
}

/**
 * Parse a strict dotted-quad IPv4 address into 4 octets, or null if invalid.
 * Rejects leading zeros, hex, and non-4-part strings.
 * @param {string} ip
 * @returns {number[] | null}
 */
export function parseStrictIpv4(ip) {
    if (typeof ip !== 'string') return null;
    const parts = ip.split('.');
    if (parts.length !== 4) return null;
    const octets = [];
    for (const part of parts) {
        if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null;
        const n = Number(part);
        if (n < 0 || n > 255) return null;
        octets.push(n);
    }
    return octets;
}

/**
 * Return true if an IPv4 octet tuple falls in any non-global-unicast range.
 * @param {number[]} o
 * @returns {boolean}
 */
function isDisallowedIpv4Octets(o) {
    const [a, b, c] = o;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8 (RFC1918)
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
    if (a === 127) return true; // 127.0.0.0/8 (loopback)
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local & metadata)
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC1918)
    if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
    if (a === 192 && b === 0 && c === 2) return true; // TEST-NET-1
    if (a === 192 && b === 88 && c === 99) return true; // 6to4 relay
    if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC1918)
    if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking
    if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
    if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
    if (a >= 224) return true; // Multicast & reserved
    return false;
}

/**
 * Expand an IPv6 string (without brackets or zone id) into 8 16-bit integer groups.
 * @param {string} rawIp
 * @returns {number[] | null}
 */
export function parseIpv6Groups(rawIp) {
    if (typeof rawIp !== 'string' || !rawIp || rawIp.includes('%')) return null;
    let ip = rawIp.toLowerCase();

    const lastColon = ip.lastIndexOf(':');
    if (lastColon !== -1 && ip.slice(lastColon + 1).includes('.')) {
        const v4 = parseStrictIpv4(ip.slice(lastColon + 1));
        if (!v4) return null;
        const g1 = ((v4[0] << 8) | v4[1]).toString(16);
        const g2 = ((v4[2] << 8) | v4[3]).toString(16);
        ip = `${ip.slice(0, lastColon + 1)}${g1}:${g2}`;
    }

    const dblParts = ip.split('::');
    if (dblParts.length > 2) return null;

    const parsePart = (part) => {
        if (!part) return [];
        const tokens = part.split(':');
        const out = [];
        for (const tok of tokens) {
            if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
            out.push(Number.parseInt(tok, 16));
        }
        return out;
    };

    if (dblParts.length === 2) {
        const left = parsePart(dblParts[0]);
        const right = parsePart(dblParts[1]);
        if (!left || !right) return null;
        const missing = 8 - left.length - right.length;
        if (missing < 1) return null;
        return [...left, ...new Array(missing).fill(0), ...right];
    }

    const full = parsePart(dblParts[0]);
    if (!full || full.length !== 8) return null;
    return full;
}

/**
 * Return true if an IPv4 or IPv6 address is non-public or unparseable (fail-closed).
 * @param {string} rawIp
 * @returns {boolean}
 */
export function isDisallowedIp(rawIp) {
    if (typeof rawIp !== 'string') return true;
    const ip = rawIp.trim().replace(/^\[|\]$/g, '');
    if (!ip) return true;
    if (ip.includes('%')) return true;

    if (!ip.includes(':')) {
        const octets = parseStrictIpv4(ip);
        if (!octets) return true;
        return isDisallowedIpv4Octets(octets);
    }

    const g = parseIpv6Groups(ip);
    if (!g) return true;

    // :: and ::1 and IPv4-compatible ::/96
    const firstSixZero = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0;
    if (firstSixZero) return true;

    // IPv4-mapped IPv6 ::ffff:0:0/96
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) {
        const embedded = [(g[6] >> 8) & 0xff, g[6] & 0xff, (g[7] >> 8) & 0xff, g[7] & 0xff];
        return isDisallowedIpv4Octets(embedded);
    }

    // IPv4-translated ::ffff:0:0:0/96
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0) return true;

    // NAT64: 64:ff9b::/96 and 64:ff9b:1::/48
    if (g[0] === 0x0064 && g[1] === 0xff9b) return true;

    // Discard prefix 100::/64
    if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true;

    // Teredo 2001:0000::/32 and documentation 2001:db8::/32
    if (g[0] === 0x2001 && (g[1] === 0x0000 || g[1] === 0x0db8)) return true;

    // Benchmarking 2001:2::/48 (RFC 5180)
    if (g[0] === 0x2001 && g[1] === 0x0002 && g[2] === 0x0000) return true;

    // ORCHID 2001:10::/28 (RFC 4843) and ORCHIDv2 2001:20::/28 (RFC 7343)
    if (g[0] === 0x2001 && ((g[1] & 0xfff0) === 0x0010 || (g[1] & 0xfff0) === 0x0020)) return true;

    // 6to4 2002::/16
    if (g[0] === 0x2002) return true;

    // ULA fc00::/7
    if ((g[0] & 0xfe00) === 0xfc00) return true;

    // Link-local fe80::/10
    if ((g[0] & 0xffc0) === 0xfe80) return true;

    // Deprecated site-local fec0::/10
    if ((g[0] & 0xffc0) === 0xfec0) return true;

    // Multicast ff00::/8
    if ((g[0] & 0xff00) === 0xff00) return true;

    return false;
}

/**
 * Detect ambiguous/obfuscated numeric IPv4 hostnames.
 * @param {string} hostname
 * @returns {boolean}
 */
export function isAmbiguousNumericHost(hostname) {
    const h = hostname.toLowerCase();
    if (/^0x[0-9a-f]+$/.test(h)) return true;
    if (/^\d+$/.test(h)) return true;
    const parts = h.split('.');
    if (parts.length >= 2 && parts.length <= 4) {
        const allNumeric = parts.every((p) => /^(?:\d+|0x[0-9a-f]+)$/i.test(p));
        if (allNumeric) {
            if (parts.length < 4) return true;
            if (parts.some((p) => p.startsWith('0x') || (p.length > 1 && p.startsWith('0')))) {
                return true;
            }
        }
    }
    return false;
}

/**
 * Validate an MX hostname lexically before DNS lookup or socket connection.
 * @param {string} rawHostname
 * @returns {string}
 */
export function assertSafeMxHostname(rawHostname) {
    const hostname = String(rawHostname || '')
        .trim()
        .toLowerCase()
        .replace(/^\[|\]$/g, '')
        .replace(/\.+$/, '');

    if (!hostname) {
        throw new SsrfBlockedError('Blocked empty MX hostname.');
    }
    if (BLOCKED_EXACT_HOSTNAMES.has(hostname)) {
        throw new SsrfBlockedError(`Blocked restricted MX hostname: ${hostname}`, { hostname });
    }
    for (const suffix of BLOCKED_SUFFIX_HOSTNAMES) {
        if (hostname.endsWith(suffix)) {
            throw new SsrfBlockedError(`Blocked restricted MX hostname suffix: ${hostname}`, { hostname });
        }
    }
    if (isAmbiguousNumericHost(hostname)) {
        throw new SsrfBlockedError(`Blocked ambiguous numeric MX hostname: ${hostname}`, { hostname });
    }
    return hostname;
}

/**
 * Resolves A/AAAA records using a dedicated cancellable c-ares `dns.Resolver`
 * (avoiding global libuv `dns.lookup()` threadpool exhaustion!).
 *
 * @param {string} hostname
 * @param {{ timeoutMs: number, signal?: AbortSignal }} opts
 * @returns {Promise<Array<{ address: string, family: number }>>}
 */
export async function defaultCaresDnsLookup(hostname, opts) {
    const timeoutMs = Math.max(250, Number(opts?.timeoutMs) || DNS_LOOKUP_TIMEOUT_MS);
    const r4Resolver = new dns.Resolver({ timeout: timeoutMs, tries: 1 });
    const r6Resolver = new dns.Resolver({ timeout: timeoutMs, tries: 1 });
    const cancel = () => {
        try {
            r4Resolver.cancel();
        } catch {
            // ignore
        }
        try {
            r6Resolver.cancel();
        } catch {
            // ignore
        }
    };

    const queryPromise = Promise.allSettled([
        r4Resolver.resolve4(hostname),
        r6Resolver.resolve6(hostname),
    ]).then(([r4, r6]) => {
        const out = [];
        if (r4.status === 'fulfilled' && Array.isArray(r4.value)) {
            for (const address of r4.value) out.push({ address, family: 4 });
        }
        if (r6.status === 'fulfilled' && Array.isArray(r6.value)) {
            for (const address of r6.value) out.push({ address, family: 6 });
        }
        return out;
    });

    return withAbortAndTimeout(queryPromise, {
        timeoutMs,
        signal: opts?.signal,
        label: `DNS lookup for MX ${hostname}`,
        onCancel: cancel,
    });
}

/**
 * Resolves an MX hostname using cancellable c-ares DNS and verifies ALL resolved IP addresses
 * are global unicast public IPs. Throws `SsrfBlockedError` if any address is non-public.
 *
 * @param {string} mxHost
 * @param {{
 *   dnsLookup?: (hostname: string, opts?: { timeoutMs?: number, signal?: AbortSignal }) => Promise<Array<{ address: string, family: number }>>,
 *   timeoutMs?: number,
 *   signal?: AbortSignal,
 * }} [options]
 * @returns {Promise<{ hostname: string, pinnedAddress: string, pinnedFamily: number, addresses: Array<{ address: string, family: number }> }>}
 */
export async function resolveAndAssertSafeMxHost(mxHost, options = {}) {
    const timeoutMs = Math.max(250, Number(options.timeoutMs) || DNS_LOOKUP_TIMEOUT_MS);
    const signal = options.signal;
    const hostname = assertSafeMxHostname(mxHost);
    const ipFamily = net.isIP(hostname);
    let addresses;

    if (ipFamily === 4 || ipFamily === 6) {
        if (isDisallowedIp(hostname)) {
            throw new SsrfBlockedError(`Blocked non-public MX IP address: ${hostname}`, { hostname, ip: hostname });
        }
        addresses = [{ address: hostname, family: ipFamily }];
    } else {
        let resolved;
        try {
            if (options.dnsLookup) {
                const lookupPromise = Promise.resolve().then(() => options.dnsLookup(hostname, { timeoutMs, signal }));
                resolved = await withAbortAndTimeout(lookupPromise, {
                    timeoutMs,
                    signal,
                    label: `DNS lookup for MX ${hostname}`,
                });
            } else {
                resolved = await defaultCaresDnsLookup(hostname, { timeoutMs, signal });
            }
        } catch (err) {
            throw new SsrfBlockedError(`MX DNS lookup failed for ${hostname}: ${err?.message || err}`, {
                hostname,
                reason: err?.code === 'ETIMEDOUT' ? 'dns_timeout' : err?.code === 'ABORT_ERR' ? 'dns_aborted' : 'dns_failure',
            });
        }

        if (!Array.isArray(resolved) || resolved.length === 0) {
            throw new SsrfBlockedError(`MX DNS lookup returned no addresses for ${hostname}`, { hostname });
        }

        for (const rec of resolved) {
            const addr = rec?.address;
            if (!addr || isDisallowedIp(addr)) {
                throw new SsrfBlockedError(
                    `Blocked MX hostname ${hostname}: resolved to disallowed IP ${addr}`,
                    { hostname, ip: addr },
                );
            }
        }

        addresses = resolved.map((rec) => ({
            address: rec.address,
            family: rec.family || net.isIP(rec.address) || 4,
        }));
    }

    addresses.sort((a, b) => a.family - b.family);
    const pinned = addresses[0];

    return {
        hostname,
        pinnedAddress: pinned.address,
        pinnedFamily: pinned.family,
        addresses,
    };
}
