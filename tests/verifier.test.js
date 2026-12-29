import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
    DISPOSABLE_DOMAINS,
    fingerprintEmailProvider,
    isDisposableDomain,
    isFreeMailDomain,
    isRoleLocalPart,
    suggestDomainTypo,
} from '../src/domain-data.js';
import {
    createCachedDnsResolver,
    parseDmarcRecord,
    parseMtaStsRecord,
    parseMxRecords,
    parseSpfRecord,
} from '../src/dns-resolver.js';
import { parseAndNormalizeEmail, verifySingleEmail } from '../src/verifier.js';

function createMockDnsResolver(map = {}) {
    const counts = { mx: 0, txt: 0, a: 0, aaaa: 0 };
    const resolver = createCachedDnsResolver({
        checkMtaSts: true,
        resolver: {
            resolveMx: async (host) => {
                counts.mx++;
                const entry = map[host];
                if (!entry || entry.notFound) {
                    const err = new Error('NXDOMAIN');
                    err.code = 'ENOTFOUND';
                    throw err;
                }
                if (entry.mxError) {
                    const err = new Error(entry.mxError);
                    err.code = entry.mxError;
                    throw err;
                }
                if (!entry.mx) {
                    const err = new Error('ENODATA');
                    err.code = 'ENODATA';
                    throw err;
                }
                return entry.mx;
            },
            resolveTxt: async (host) => {
                counts.txt++;
                const entry = map[host];
                if (entry?.txt) return entry.txt;
                const err = new Error('ENODATA');
                err.code = 'ENODATA';
                throw err;
            },
            resolve4: async (host) => {
                counts.a++;
                const entry = map[host];
                if (entry?.a) return entry.a;
                const err = new Error('ENODATA');
                err.code = 'ENODATA';
                throw err;
            },
            resolve6: async (host) => {
                counts.aaaa++;
                const entry = map[host];
                if (entry?.aaaa) return entry.aaaa;
                const err = new Error('ENODATA');
                err.code = 'ENODATA';
                throw err;
            },
        },
    });
    return { resolver, counts };
}

describe('Layer 1: Syntax & Unicode/Punycode normalization', () => {
    it('accepts valid standard, quoted, and unicode IDN emails', () => {
        const std = parseAndNormalizeEmail('  Alex.Smith+tag@Example.COM  ');
        assert.equal(std.syntaxValid, true);
        assert.equal(std.normalizedEmail, 'Alex.Smith+tag@example.com');
        assert.equal(std.localPart, 'Alex.Smith+tag');
        assert.equal(std.asciiDomain, 'example.com');

        const idn = parseAndNormalizeEmail('user@münchen.de');
        assert.equal(idn.syntaxValid, true);
        assert.equal(idn.asciiDomain, 'xn--mnchen-3ya.de');
        assert.ok(idn.reasons.includes('unicode_domain_normalized'));
    });

    it('rejects malformed syntax, CRLF injection, multiple @, IP literals, and excessive length', () => {
        assert.equal(parseAndNormalizeEmail('').syntaxValid, false);
        assert.equal(parseAndNormalizeEmail('not-an-email').syntaxValid, false);
        assert.equal(parseAndNormalizeEmail('a@b@c.com').syntaxValid, false);
        assert.equal(parseAndNormalizeEmail('user@domain').syntaxValid, false);
        assert.equal(parseAndNormalizeEmail('user\r\n@example.com').syntaxValid, false);
        assert.equal(parseAndNormalizeEmail('user@[127.0.0.1]').syntaxValid, false);
        assert.equal(parseAndNormalizeEmail(`${'a'.repeat(65)}@example.com`).syntaxValid, false);
    });
});

describe('Layers 2 & 3: Disposable, Free-Mail, Typo, Role, Provider Fingerprinting', () => {
    it('ships 200+ disposable domains and detects subdomains', () => {
        assert.ok(DISPOSABLE_DOMAINS.size >= 200, `Expected >=200 disposable domains, got ${DISPOSABLE_DOMAINS.size}`);
        assert.equal(isDisposableDomain('mailinator.com'), true);
        assert.equal(isDisposableDomain('sub.mailinator.com'), true);
        assert.equal(isDisposableDomain('guerrillamail.com'), true);
        assert.equal(isDisposableDomain('stripe.com'), false);
        assert.equal(isDisposableDomain('gmail.com'), false);
    });

    it('detects free-mail providers and typo suggestions', () => {
        assert.equal(isFreeMailDomain('gmail.com'), true);
        assert.equal(isFreeMailDomain('outlook.com'), true);
        assert.equal(isFreeMailDomain('proton.me'), true);
        assert.equal(isFreeMailDomain('stripe.com'), false);

        assert.equal(suggestDomainTypo('gmial.com'), 'gmail.com');
        assert.equal(suggestDomainTypo('outlok.com'), 'outlook.com');
        assert.equal(suggestDomainTypo('yaho.com'), 'yahoo.com');
        assert.equal(suggestDomainTypo('iclod.com'), 'icloud.com');
        assert.equal(suggestDomainTypo('gmail.com'), null);
    });

    it('classifies role accounts including +tag aliases', () => {
        assert.equal(isRoleLocalPart('info'), true);
        assert.equal(isRoleLocalPart('support+vip'), true);
        assert.equal(isRoleLocalPart('no-reply'), true);
        assert.equal(isRoleLocalPart('billing'), true);
        assert.equal(isRoleLocalPart('postmaster'), true);
        assert.equal(isRoleLocalPart('alex.smith'), false);
    });

    it('fingerprints major email providers from MX hostnames', () => {
        assert.equal(fingerprintEmailProvider(['aspmx.l.google.com']), 'google_workspace');
        assert.equal(fingerprintEmailProvider(['stripe-com.mail.protection.outlook.com']), 'microsoft_365');
        assert.equal(fingerprintEmailProvider(['mail.protonmail.ch']), 'proton');
        assert.equal(fingerprintEmailProvider(['mx.zoho.com']), 'zoho');
        assert.equal(fingerprintEmailProvider(['in1-smtp.messagingengine.com']), 'fastmail');
        assert.equal(fingerprintEmailProvider(['us-smtp-inbound-1.mimecast.com']), 'mimecast');
        assert.equal(fingerprintEmailProvider(['mxa-001234.gslb.pphosted.com']), 'proofpoint');
        assert.equal(fingerprintEmailProvider(['mx01.mail.icloud.com']), 'icloud');
        assert.equal(fingerprintEmailProvider(['mta7.am0.yahoodns.net']), 'yahoo');
        assert.equal(fingerprintEmailProvider(['mail.mycompany.org']), 'self_hosted');
        assert.equal(fingerprintEmailProvider([]), 'none');
    });
});

describe('Layers 4 & 5: DNS MX/Null-MX, SPF, DMARC, MTA-STS, and Caching', () => {
    it('detects RFC 7505 Null MX and parses SPF/DMARC/MTA-STS records', () => {
        assert.deepEqual(parseMxRecords([{ priority: 0, exchange: '.' }]), {
            nullMx: true,
            ambiguousNullMx: false,
            mxHosts: [],
            sortedMx: [],
        });

        const dual = parseMxRecords([
            { priority: 0, exchange: '.' },
            { priority: 10, exchange: 'mail.example.com.' },
        ]);
        assert.equal(dual.nullMx, false);
        assert.equal(dual.ambiguousNullMx, true);
        assert.deepEqual(dual.mxHosts, ['mail.example.com']);

        assert.equal(parseSpfRecord(['v=spf1 include:_spf.google.com ~all']), 'v=spf1 include:_spf.google.com ~all');
        assert.deepEqual(parseDmarcRecord(['v=DMARC1; p=reject; rua=mailto:dmarc@example.com']), {
            record: 'v=DMARC1; p=reject; rua=mailto:dmarc@example.com',
            policy: 'reject',
        });
        assert.equal(parseMtaStsRecord(['v=STSv1; id=20260101T000000']), 'v=STSv1; id=20260101T000000');
    });

    it('coalesces concurrent DNS queries for the same domain (10 emails @ 1 domain = 1 MX query)', async () => {
        const { resolver, counts } = createMockDnsResolver({
            'stripe.com': {
                mx: [{ priority: 1, exchange: 'aspmx.l.google.com.' }],
                txt: [['v=spf1 include:_spf.google.com -all']],
            },
            '_dmarc.stripe.com': {
                txt: [['v=DMARC1; p=reject']],
            },
            '_mta-sts.stripe.com': {
                txt: [['v=STSv1; id=123']],
            },
        });

        const results = await Promise.all(
            Array.from({ length: 10 }, (_, i) => verifySingleEmail(`user${i}@stripe.com`, { dnsResolver: resolver })),
        );

        assert.equal(counts.mx, 1);
        assert.equal(results.filter((r) => !r.dnsCached).length, 1);
        assert.equal(results.filter((r) => r.dnsCached).length, 9);
        assert.equal(results[0].verdict, 'valid');
        assert.equal(results[0].emailProvider, 'google_workspace');
        assert.equal(results[0].hasSpf, true);
        assert.equal(results[0].hasDmarc, true);
        assert.equal(results[0].dmarcPolicy, 'reject');
        assert.equal(results[0].hasMtaSts, true);
        assert.equal(results[0].smtpStatus, 'skipped');
    });

    it('marks Null MX as invalid, A-fallback as risky, transient DNS errors as unknown, disposable/typo as risky', async () => {
        const { resolver } = createMockDnsResolver({
            'nullmx.example': { mx: [{ priority: 0, exchange: '.' }] },
            'afallback.example': { a: ['93.184.216.34'] },
            'servfail.example': { mxError: 'SERVFAIL' },
            'mailinator.com': { mx: [{ priority: 10, exchange: 'mail.mailinator.com' }] },
            'gmial.com': { mx: [{ priority: 10, exchange: 'mx.gmial.com' }] },
            'google.com': {
                mx: [{ priority: 10, exchange: 'smtp.google.com' }],
                txt: [['v=spf1 include:_spf.google.com ~all']],
            },
        });

        const nullMxRes = await verifySingleEmail('a@nullmx.example', { dnsResolver: resolver });
        assert.equal(nullMxRes.verdict, 'invalid');
        assert.equal(nullMxRes.nullMx, true);

        const aRes = await verifySingleEmail('a@afallback.example', { dnsResolver: resolver });
        assert.equal(aRes.verdict, 'risky');
        assert.equal(aRes.hasMx, false);
        assert.equal(aRes.hasAddressFallback, true);

        const errRes = await verifySingleEmail('a@servfail.example', { dnsResolver: resolver });
        assert.equal(errRes.verdict, 'unknown');

        const dispRes = await verifySingleEmail('user@mailinator.com', { dnsResolver: resolver });
        assert.equal(dispRes.verdict, 'risky');
        assert.equal(dispRes.isDisposable, true);

        const typoRes = await verifySingleEmail('bad@gmial.com', { dnsResolver: resolver });
        assert.equal(typoRes.verdict, 'risky');
        assert.equal(typoRes.didYouMean, 'bad@gmail.com');

        const roleRes = await verifySingleEmail('info@google.com', { dnsResolver: resolver });
        assert.equal(roleRes.verdict, 'risky');
        assert.equal(roleRes.isRoleAccount, true);
    });

    it('aborts in-flight DNS lookup cleanly via AbortSignal without unhandledRejection', async () => {
        const controller = new AbortController();
        const resolver = createCachedDnsResolver({
            timeoutMs: 5_000,
            resolver: {
                resolveMx: () => new Promise((_, reject) => {
                    setTimeout(() => reject(new Error('late rejection after abort')), 30);
                }),
                resolveTxt: async () => [],
            },
        });
        setTimeout(() => controller.abort(), 5);
        const res = await resolver.lookup('slow.example', { signal: controller.signal });
        assert.equal(res.dnsTransientError, true);
        assert.deepEqual(res.dnsErrors, ['MX:ABORT_ERR']);
        await new Promise((r) => setTimeout(r, 50)); // ensure late rejection was swallowed safely
    });

    it('does not cache dnsTransientError or ABORT_ERR and never poisons subsequent callers', async () => {
        let attempts = 0;
        const resolver = createCachedDnsResolver({
            timeoutMs: 5_000,
            resolver: {
                resolveMx: async () => {
                    attempts++;
                    if (attempts === 1) {
                        const err = new Error('temporary SERVFAIL');
                        err.code = 'SERVFAIL';
                        throw err;
                    }
                    return [{ priority: 10, exchange: 'aspmx.l.google.com' }];
                },
                resolveTxt: async () => [['v=spf1 include:_spf.google.com ~all']],
            },
        });

        const first = await resolver.lookup('flaky.example');
        assert.equal(first.dnsTransientError, true);

        const second = await resolver.lookup('flaky.example');
        assert.equal(second.dnsTransientError, false);
        assert.equal(second.hasMx, true);
        assert.equal(second.cached, false);
        assert.equal(attempts, 2);

        const third = await resolver.lookup('flaky.example');
        assert.equal(third.cached, true);
        assert.equal(attempts, 2);
    });
});
