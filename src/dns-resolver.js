import dns from 'node:dns/promises';
import { DEFAULT_TIMEOUT_MS } from './config.js';
import { fingerprintEmailProvider } from './domain-data.js';

const NO_RECORD_CODES = new Set(['ENODATA', 'NODATA']);
const NOT_FOUND_CODES = new Set(['ENOTFOUND', 'NXDOMAIN']);

/**
 * Races `promise` against a strict timeout and optional `AbortSignal`.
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

function flattenTxtRecords(records) {
    if (!Array.isArray(records)) return [];
    return records
        .map((chunks) => (Array.isArray(chunks) ? chunks.join('') : String(chunks || '')))
        .map((s) => s.trim())
        .filter(Boolean);
}

/**
 * Extracts SPF record (`v=spf1 ...`) from flattened TXT records.
 * @param {string[]} txtRecords
 * @returns {string | null}
 */
export function parseSpfRecord(txtRecords) {
    for (const txt of txtRecords) {
        if (/^v=spf1(?:\s|$)/i.test(txt)) {
            return txt;
        }
    }
    return null;
}

/**
 * Extracts DMARC record (`v=DMARC1; ...`) and its policy (`none|quarantine|reject`).
 * @param {string[]} txtRecords
 * @returns {{ record: string | null, policy: 'none' | 'quarantine' | 'reject' | null }}
 */
export function parseDmarcRecord(txtRecords) {
    for (const txt of txtRecords) {
        if (/^v=DMARC1\s*;/i.test(txt) || /^v=DMARC1$/i.test(txt)) {
            const match = txt.match(/(?:^|;)\s*p\s*=\s*(none|quarantine|reject)\b/i);
            return {
                record: txt,
                policy: match ? /** @type {'none' | 'quarantine' | 'reject'} */ (match[1].toLowerCase()) : null,
            };
        }
    }
    return { record: null, policy: null };
}

/**
 * Extracts MTA-STS TXT record (`v=STSv1; ...`).
 * @param {string[]} txtRecords
 * @returns {string | null}
 */
export function parseMtaStsRecord(txtRecords) {
    for (const txt of txtRecords) {
        if (/^v=STSv1(?:\s*;|$)/i.test(txt)) {
            return txt;
        }
    }
    return null;
}

/**
 * Parses MX records, detecting RFC 7505 Null MX (`0 .`) AND ambiguous dual MX
 * configurations combining `0 .` with real mail exchangers.
 *
 * @param {Array<{ exchange?: string, priority?: number }>} mxRecords
 * @returns {{ nullMx: boolean, ambiguousNullMx: boolean, mxHosts: string[], sortedMx: Array<{ exchange: string, priority: number }> }}
 */
export function parseMxRecords(mxRecords) {
    if (!Array.isArray(mxRecords) || mxRecords.length === 0) {
        return { nullMx: false, ambiguousNullMx: false, mxHosts: [], sortedMx: [] };
    }

    const isNullEntry = (r) => {
        const ex = String(r?.exchange ?? '').trim();
        return (ex === '' || ex === '.') && (r?.priority === 0 || r?.priority === undefined);
    };

    const hasNullEntry = mxRecords.some(isNullEntry);

    if (mxRecords.length === 1 && hasNullEntry) {
        return { nullMx: true, ambiguousNullMx: false, mxHosts: [], sortedMx: [] };
    }

    const sortedMx = mxRecords
        .map((r) => ({
            exchange: String(r?.exchange ?? '').trim().toLowerCase().replace(/\.+$/, ''),
            priority: Number.isFinite(Number(r?.priority)) ? Number(r.priority) : 10,
        }))
        .filter((r) => r.exchange && r.exchange !== '.')
        .sort((a, b) => a.priority - b.priority || a.exchange.localeCompare(b.exchange));

    if (sortedMx.length === 0) {
        return { nullMx: true, ambiguousNullMx: false, mxHosts: [], sortedMx: [] };
    }

    const seen = new Set();
    const mxHosts = [];
    for (const r of sortedMx) {
        if (!seen.has(r.exchange)) {
            seen.add(r.exchange);
            mxHosts.push(r.exchange);
        }
    }

    return {
        nullMx: false,
        ambiguousNullMx: hasNullEntry && mxHosts.length > 0,
        mxHosts,
        sortedMx,
    };
}

/**
 * Creates a cached DNS resolver for Layers 4 & 5 using dedicated cancellable
 * `dns.Resolver` (c-ares) instances + `AbortSignal` support.
 *
 * @param {{
 *   timeoutMs?: number,
 *   checkMtaSts?: boolean,
 *   signal?: AbortSignal,
 *   resolver?: {
 *     resolveMx: (host: string) => Promise<any[]>,
 *     resolveTxt: (host: string) => Promise<any[]>,
 *     resolve4?: (host: string) => Promise<string[]>,
 *     resolve6?: (host: string) => Promise<string[]>,
 *   },
 *   maxCacheEntries?: number,
 * }} [options]
 */
export function createCachedDnsResolver(options = {}) {
    const timeoutMs = Math.max(250, Number(options.timeoutMs) || DEFAULT_TIMEOUT_MS);
    const checkMtaSts = Boolean(options.checkMtaSts);
    const defaultSignal = options.signal;
    const maxCacheEntries = Math.max(100, Number(options.maxCacheEntries) || 10_000);
    const injectedResolver = options.resolver ?? null;

    /** @type {Map<string, Promise<any>>} */
    const cache = new Map();
    let cacheHits = 0;
    let cacheMisses = 0;

    function createScopedResolver() {
        if (injectedResolver) {
            return { api: injectedResolver, cancel: () => {} };
        }
        const r = new dns.Resolver({ timeout: timeoutMs, tries: 1 });
        return {
            api: r,
            cancel: () => {
                try {
                    r.cancel();
                } catch {
                    // ignore
                }
            },
        };
    }

    async function querySafe(fn, label, signal, cancel) {
        try {
            const p = Promise.resolve().then(fn);
            const value = await withAbortAndTimeout(p, {
                timeoutMs,
                signal,
                label,
                onCancel: cancel,
            });
            return { ok: true, value, code: null, error: null };
        } catch (err) {
            const code = err?.code || 'ERROR';
            return { ok: false, value: null, code, error: err?.message || String(err) };
        }
    }

    async function lookupDomainUncached(asciiDomain, signal) {
        const mxScoped = createScopedResolver();
        const mxRes = await querySafe(
            () => mxScoped.api.resolveMx(asciiDomain),
            `MX ${asciiDomain}`,
            signal,
            mxScoped.cancel,
        );

        let domainNotFound = false;
        let dnsTransientError = false;
        const dnsErrors = [];

        let nullMx = false;
        let ambiguousNullMx = false;
        let mxHosts = [];
        let sortedMx = [];
        let hasMx = false;
        let hasAddressFallback = false;

        if (mxRes.ok) {
            const parsed = parseMxRecords(mxRes.value);
            nullMx = parsed.nullMx;
            ambiguousNullMx = parsed.ambiguousNullMx;
            mxHosts = parsed.mxHosts;
            sortedMx = parsed.sortedMx;
            hasMx = mxHosts.length > 0 && !nullMx;
        } else if (NOT_FOUND_CODES.has(mxRes.code)) {
            domainNotFound = true;
        } else if (!NO_RECORD_CODES.has(mxRes.code)) {
            dnsTransientError = true;
            dnsErrors.push(`MX:${mxRes.code}`);
        }

        // RFC 5321 §5.1 fallback: if no MX record (and not Null MX / NXDOMAIN), check A/AAAA.
        if (!hasMx && !nullMx && !domainNotFound && !dnsTransientError) {
            const aScoped = createScopedResolver();
            const aaaaScoped = createScopedResolver();
            const [aRes, aaaaRes] = await Promise.all([
                aScoped.api.resolve4
                    ? querySafe(() => aScoped.api.resolve4(asciiDomain), `A ${asciiDomain}`, signal, aScoped.cancel)
                    : Promise.resolve({ ok: false, code: 'ENODATA', value: null }),
                aaaaScoped.api.resolve6
                    ? querySafe(() => aaaaScoped.api.resolve6(asciiDomain), `AAAA ${asciiDomain}`, signal, aaaaScoped.cancel)
                    : Promise.resolve({ ok: false, code: 'ENODATA', value: null }),
            ]);
            const hasA = aRes.ok && Array.isArray(aRes.value) && aRes.value.length > 0;
            const hasAAAA = aaaaRes.ok && Array.isArray(aaaaRes.value) && aaaaRes.value.length > 0;
            hasAddressFallback = hasA || hasAAAA;
            if (!hasAddressFallback && NOT_FOUND_CODES.has(aRes.code) && NOT_FOUND_CODES.has(aaaaRes.code)) {
                domainNotFound = true;
            }
        }

        let hasSpf = false;
        let spfRecord = null;
        let hasDmarc = false;
        let dmarcPolicy = null;
        let dmarcRecord = null;
        let hasMtaSts = checkMtaSts ? false : null;
        let mtaStsRecord = null;

        // Only query SPF / DMARC / MTA-STS for domains that exist and do not publish Null MX.
        if (!domainNotFound && !nullMx && (hasMx || hasAddressFallback || dnsTransientError)) {
            const spfScoped = createScopedResolver();
            const dmarcScoped = createScopedResolver();
            const mtaScoped = checkMtaSts ? createScopedResolver() : null;

            const [txtRes, dmarcRes, mtaStsRes] = await Promise.all([
                querySafe(() => spfScoped.api.resolveTxt(asciiDomain), `TXT ${asciiDomain}`, signal, spfScoped.cancel),
                querySafe(() => dmarcScoped.api.resolveTxt(`_dmarc.${asciiDomain}`), `DMARC ${asciiDomain}`, signal, dmarcScoped.cancel),
                checkMtaSts && mtaScoped
                    ? querySafe(() => mtaScoped.api.resolveTxt(`_mta-sts.${asciiDomain}`), `MTA-STS ${asciiDomain}`, signal, mtaScoped.cancel)
                    : Promise.resolve(null),
            ]);

            const spfTxt = txtRes.ok ? flattenTxtRecords(txtRes.value) : [];
            spfRecord = parseSpfRecord(spfTxt);
            hasSpf = Boolean(spfRecord);

            const dmarcTxt = dmarcRes.ok ? flattenTxtRecords(dmarcRes.value) : [];
            const parsedDmarc = parseDmarcRecord(dmarcTxt);
            hasDmarc = Boolean(parsedDmarc.record);
            dmarcPolicy = parsedDmarc.policy;
            dmarcRecord = parsedDmarc.record;

            if (checkMtaSts && mtaStsRes) {
                const mtaTxt = mtaStsRes.ok ? flattenTxtRecords(mtaStsRes.value) : [];
                mtaStsRecord = parseMtaStsRecord(mtaTxt);
                hasMtaSts = Boolean(mtaStsRecord);
            }
        }

        const emailProvider = nullMx
            ? 'none'
            : hasMx
                ? fingerprintEmailProvider(mxHosts)
                : hasAddressFallback
                    ? 'self_hosted'
                    : 'none';

        return {
            domain: asciiDomain,
            domainNotFound,
            dnsTransientError,
            dnsErrors,
            hasMx,
            nullMx,
            ambiguousNullMx,
            hasAddressFallback,
            mxHosts,
            sortedMx,
            emailProvider,
            hasSpf,
            spfRecord,
            hasDmarc,
            dmarcPolicy,
            dmarcRecord,
            hasMtaSts,
            mtaStsRecord,
        };
    }

    /**
     * Looks up DNS records for `asciiDomain` using the coalesced in-memory cache.
     *
     * @param {string} asciiDomain
     * @param {{ signal?: AbortSignal }} [opts]
     * @returns {Promise<any & { cached: boolean }>}
     */
    async function lookup(asciiDomain, opts = {}) {
        const signal = opts.signal ?? defaultSignal;
        const key = String(asciiDomain || '').toLowerCase().replace(/\.+$/, '');
        if (!key) {
            return {
                domain: '',
                domainNotFound: true,
                dnsTransientError: false,
                dnsErrors: [],
                hasMx: false,
                nullMx: false,
                ambiguousNullMx: false,
                hasAddressFallback: false,
                mxHosts: [],
                sortedMx: [],
                emailProvider: 'none',
                hasSpf: false,
                spfRecord: null,
                hasDmarc: false,
                dmarcPolicy: null,
                dmarcRecord: null,
                hasMtaSts: checkMtaSts ? false : null,
                mtaStsRecord: null,
                cached: false,
            };
        }

        const existing = cache.get(key);
        if (existing) {
            cacheHits++;
            const data = await existing;
            return { ...data, cached: true };
        }

        cacheMisses++;

        // Caller-scoped AbortSignal runs unshared so aborting Caller A never poisons Caller B.
        if (signal) {
            const data = await lookupDomainUncached(key, signal);
            if (!data.dnsTransientError) {
                if (cache.size >= maxCacheEntries) {
                    const oldestKey = cache.keys().next().value;
                    if (oldestKey !== undefined) cache.delete(oldestKey);
                }
                cache.set(key, Promise.resolve(data));
            }
            return { ...data, cached: false };
        }

        if (cache.size >= maxCacheEntries) {
            const oldestKey = cache.keys().next().value;
            if (oldestKey !== undefined) cache.delete(oldestKey);
        }

        const pending = lookupDomainUncached(key, undefined).then((data) => {
            if (data.dnsTransientError && cache.get(key) === pending) {
                cache.delete(key);
            }
            return data;
        });
        cache.set(key, pending);
        try {
            const data = await pending;
            return { ...data, cached: false };
        } catch (err) {
            if (cache.get(key) === pending) {
                cache.delete(key);
            }
            throw err;
        }
    }

    return {
        lookup,
        getStats: () => ({
            uniqueDomainsQueried: cacheMisses,
            cacheHits,
            cacheSize: cache.size,
        }),
    };
}
