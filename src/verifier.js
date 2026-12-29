import { domainToASCII } from 'node:url';
import {
    isDisposableDomain,
    isFreeMailDomain,
    isRoleLocalPart,
    suggestDomainTypo,
} from './domain-data.js';
import { probeSmtpRecipient } from './smtp-probe.js';

// RFC-5322 compatible unquoted local-part atom chars
const UNQUOTED_LOCAL_REGEX = /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/;
const QUOTED_LOCAL_REGEX = /^"(?:[^"\\]|\\.)*"$/;
const ASCII_DOMAIN_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const TLD_REGEX = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/i;

/**
 * Canonicalizes an email string for deduplication and incremental state matching:
 * trims whitespace, strips trailing dots on domain, lowercases local-part and domain,
 * and converts IDN Unicode domains to ASCII punycode via `domainToASCII`.
 *
 * @param {string} rawEmail
 * @returns {string}
 */
export function canonicalizeEmailKey(rawEmail) {
    const trimmed = String(rawEmail ?? '').trim();
    if (!trimmed) return '';
    const lastAt = trimmed.lastIndexOf('@');
    if (lastAt <= 0 || lastAt === trimmed.length - 1) {
        return trimmed.toLowerCase();
    }
    const local = trimmed.slice(0, lastAt).toLowerCase();
    const rawDomain = trimmed.slice(lastAt + 1).toLowerCase().replace(/\.+$/, '');
    const asciiDomain = domainToASCII(rawDomain).toLowerCase();
    if (!asciiDomain) {
        return `${local}@${rawDomain}`;
    }
    return `${local}@${asciiDomain}`;
}

/**
 * Layer 1: RFC-5322 syntax validation, Unicode/IDN punycode normalization, and length checks.
 *
 * @param {string} rawEmail
 * @returns {{
 *   raw: string,
 *   syntaxValid: boolean,
 *   normalizedEmail: string | null,
 *   localPart: string | null,
 *   domain: string | null,
 *   asciiDomain: string | null,
 *   reasons: string[],
 * }}
 */
export function parseAndNormalizeEmail(rawEmail) {
    const raw = String(rawEmail ?? '').trim();
    if (!raw) {
        return {
            raw: '',
            syntaxValid: false,
            normalizedEmail: null,
            localPart: null,
            domain: null,
            asciiDomain: null,
            reasons: ['empty_email'],
        };
    }

    if (/[\r\n\0]/.test(raw)) {
        return {
            raw,
            syntaxValid: false,
            normalizedEmail: null,
            localPart: null,
            domain: null,
            asciiDomain: null,
            reasons: ['invalid_control_chars'],
        };
    }

    // Must contain exactly one '@' outside quotes (simplified strict check)
    let atIndex = -1;
    let inQuotes = false;
    let escaped = false;
    for (let i = 0; i < raw.length; i++) {
        const ch = raw[i];
        if (escaped) {
            escaped = false;
            continue;
        }
        if (ch === '\\' && inQuotes) {
            escaped = true;
            continue;
        }
        if (ch === '"') {
            inQuotes = !inQuotes;
            continue;
        }
        if (ch === '@' && !inQuotes) {
            if (atIndex !== -1) {
                return {
                    raw,
                    syntaxValid: false,
                    normalizedEmail: null,
                    localPart: null,
                    domain: null,
                    asciiDomain: null,
                    reasons: ['multiple_at_symbols'],
                };
            }
            atIndex = i;
        }
    }

    if (atIndex <= 0 || atIndex === raw.length - 1) {
        return {
            raw,
            syntaxValid: false,
            normalizedEmail: null,
            localPart: null,
            domain: null,
            asciiDomain: null,
            reasons: ['invalid_syntax_missing_local_or_domain'],
        };
    }

    const localPart = raw.slice(0, atIndex);
    const domainRaw = raw.slice(atIndex + 1).toLowerCase().replace(/\.+$/, '');

    if (localPart.length > 64) {
        return {
            raw,
            syntaxValid: false,
            normalizedEmail: null,
            localPart,
            domain: domainRaw,
            asciiDomain: null,
            reasons: ['local_part_too_long'],
        };
    }

    if (/\s/.test(localPart) && !QUOTED_LOCAL_REGEX.test(localPart)) {
        return {
            raw,
            syntaxValid: false,
            normalizedEmail: null,
            localPart,
            domain: domainRaw,
            asciiDomain: null,
            reasons: ['whitespace_in_local_part'],
        };
    }

    const isQuoted = QUOTED_LOCAL_REGEX.test(localPart);
    // Allow RFC 6531 Unicode local-parts as long as no forbidden ASCII syntax chars break structure.
    const isAsciiLocalValid = UNQUOTED_LOCAL_REGEX.test(localPart);
    const hasUnicodeLocal = /[^\x00-\x7F]/.test(localPart);
    const isUnicodeLocalValid = hasUnicodeLocal
        && !localPart.startsWith('.')
        && !localPart.endsWith('.')
        && !localPart.includes('..')
        && !/[\s<>()[\]\\,;:]/.test(localPart);

    if (!isQuoted && !isAsciiLocalValid && !isUnicodeLocalValid) {
        return {
            raw,
            syntaxValid: false,
            normalizedEmail: null,
            localPart,
            domain: domainRaw,
            asciiDomain: null,
            reasons: ['invalid_local_part'],
        };
    }

    if (!domainRaw || /\s/.test(domainRaw)) {
        return {
            raw,
            syntaxValid: false,
            normalizedEmail: null,
            localPart,
            domain: domainRaw || null,
            asciiDomain: null,
            reasons: ['invalid_domain'],
        };
    }

    // Reject raw bracketed IP literals (not suitable for bulk email delivery)
    if (domainRaw.startsWith('[') && domainRaw.endsWith(']')) {
        return {
            raw,
            syntaxValid: false,
            normalizedEmail: null,
            localPart,
            domain: domainRaw,
            asciiDomain: null,
            reasons: ['ip_literal_domain_disallowed'],
        };
    }

    // Convert IDN/Unicode domains to ASCII punycode via WHATWG URL domainToASCII
    const asciiDomain = domainToASCII(domainRaw).toLowerCase();
    if (!asciiDomain || asciiDomain.length > 253) {
        return {
            raw,
            syntaxValid: false,
            normalizedEmail: null,
            localPart,
            domain: domainRaw,
            asciiDomain: null,
            reasons: ['invalid_domain_punycode_or_length'],
        };
    }

    const labels = asciiDomain.split('.');
    if (labels.length < 2) {
        return {
            raw,
            syntaxValid: false,
            normalizedEmail: null,
            localPart,
            domain: domainRaw,
            asciiDomain,
            reasons: ['missing_tld'],
        };
    }

    for (const label of labels) {
        if (!ASCII_DOMAIN_LABEL_REGEX.test(label)) {
            return {
                raw,
                syntaxValid: false,
                normalizedEmail: null,
                localPart,
                domain: domainRaw,
                asciiDomain,
                reasons: ['invalid_domain_label'],
            };
        }
    }

    const tld = labels[labels.length - 1];
    if (!TLD_REGEX.test(tld)) {
        return {
            raw,
            syntaxValid: false,
            normalizedEmail: null,
            localPart,
            domain: domainRaw,
            asciiDomain,
            reasons: ['invalid_tld'],
        };
    }

    const normalizedEmail = `${localPart}@${asciiDomain}`;
    if (normalizedEmail.length > 254) {
        return {
            raw,
            syntaxValid: false,
            normalizedEmail: null,
            localPart,
            domain: domainRaw,
            asciiDomain,
            reasons: ['email_too_long'],
        };
    }

    const reasons = [];
    if (domainRaw !== asciiDomain) {
        reasons.push('unicode_domain_normalized');
    }

    return {
        raw,
        syntaxValid: true,
        normalizedEmail,
        localPart,
        domain: domainRaw,
        asciiDomain,
        reasons,
    };
}

/**
 * Computes deterministic `verdict` and `score` (0..100) from all 6 verification layers.
 *
 * @param {object} signals
 * @returns {{ verdict: 'valid' | 'risky' | 'invalid' | 'unknown', score: number }}
 */
export function computeVerdictAndScore(signals) {
    if (!signals.syntaxValid) {
        return { verdict: 'invalid', score: 0 };
    }

    if (signals.nullMx) {
        return { verdict: 'invalid', score: 5 };
    }

    if (signals.domainNotFound) {
        return { verdict: 'invalid', score: 5 };
    }

    if (!signals.hasMx && !signals.hasAddressFallback && !signals.dnsTransientError) {
        return { verdict: 'invalid', score: 10 };
    }

    if (signals.smtpStatus === 'undeliverable') {
        return { verdict: 'invalid', score: 10 };
    }

    if (signals.dnsTransientError && !signals.hasMx) {
        return { verdict: 'unknown', score: 45 };
    }

    let score = 50; // Base for valid syntax + reachable DNS/MX

    if (signals.hasMx) score += 25;
    else if (signals.hasAddressFallback) score += 10;

    if (signals.hasSpf) score += 10;
    if (signals.hasDmarc) {
        score += 5;
        if (signals.dmarcPolicy === 'reject' || signals.dmarcPolicy === 'quarantine') {
            score += 5;
        }
    }
    if (signals.hasMtaSts === true) score += 3;

    if (signals.smtpStatus === 'deliverable') score += 5;
    if (signals.smtpStatus === 'catch_all') score -= 15;
    if (signals.smtpStatus === 'blocked_egress' || signals.smtpStatus === 'unknown') score += 0;

    if (signals.isDisposable) score -= 50;
    if (signals.isRoleAccount) score -= 10;
    if (signals.didYouMean) score -= 25;
    if (signals.hasAddressFallback && !signals.hasMx) score -= 10;
    if (!signals.hasSpf) score -= 5;
    if (!signals.hasDmarc) score -= 5;

    score = Math.max(0, Math.min(100, Math.round(score)));

    // Deterministic verdict rules
    if (signals.isDisposable) {
        return { verdict: 'risky', score: Math.min(score, 35) };
    }
    if (signals.didYouMean) {
        return { verdict: 'risky', score: Math.min(score, 45) };
    }
    if (signals.smtpStatus === 'catch_all') {
        return { verdict: 'risky', score: Math.min(score, 65) };
    }
    if (signals.hasAddressFallback && !signals.hasMx) {
        return { verdict: 'risky', score: Math.min(score, 60) };
    }
    if (signals.isRoleAccount) {
        return { verdict: 'risky', score: Math.min(score, 75) };
    }

    return { verdict: score >= 70 ? 'valid' : 'risky', score };
}

/**
 * Verifies a single email address across all 6 layers.
 *
 * @param {string} rawEmail
 * @param {{
 *   dnsResolver: ReturnType<import('./dns-resolver.js').createCachedDnsResolver>,
 *   enableSmtpProbe?: boolean,
 *   timeoutMs?: number,
 *   signal?: AbortSignal,
 *   smtpProbeImpl?: typeof probeSmtpRecipient,
 *   smtpDnsLookup?: any,
 *   smtpCreateConnection?: any,
 * }} options
 */
export async function verifySingleEmail(rawEmail, options) {
    const checkedAt = new Date().toISOString();
    const {
        dnsResolver,
        enableSmtpProbe = false,
        timeoutMs = 4_000,
        signal,
        smtpProbeImpl = probeSmtpRecipient,
    } = options;

    // Layer 1: Syntax & Unicode/Punycode normalization
    const parsed = parseAndNormalizeEmail(rawEmail);
    const reasons = [...parsed.reasons];

    if (!parsed.syntaxValid) {
        return {
            email: parsed.raw,
            normalizedEmail: null,
            localPart: parsed.localPart,
            domain: parsed.domain,
            asciiDomain: parsed.asciiDomain,
            verdict: 'invalid',
            score: 0,
            reasons,
            syntaxValid: false,
            isDisposable: false,
            isFreeProvider: false,
            isRoleAccount: false,
            didYouMean: null,
            hasMx: false,
            nullMx: false,
            hasAddressFallback: false,
            mxHosts: [],
            emailProvider: 'none',
            hasSpf: false,
            spfRecord: null,
            hasDmarc: false,
            dmarcPolicy: null,
            dmarcRecord: null,
            hasMtaSts: null,
            mtaStsRecord: null,
            smtpStatus: 'skipped',
            smtpDetail: null,
            dnsCached: false,
            checkedAt,
        };
    }

    const asciiDomain = /** @type {string} */ (parsed.asciiDomain);
    const localPart = /** @type {string} */ (parsed.localPart);

    // Layer 2: Disposable, free-mail, and typo suggestion
    const isDisposable = isDisposableDomain(asciiDomain);
    const isFreeProvider = isFreeMailDomain(asciiDomain);
    const typoDomain = isDisposable ? null : suggestDomainTypo(asciiDomain);
    const didYouMean = typoDomain ? `${localPart}@${typoDomain}` : null;

    if (isDisposable) reasons.push('disposable_domain');
    if (isFreeProvider) reasons.push('free_email_provider');
    if (didYouMean) reasons.push(`possible_typo:${typoDomain}`);

    // Layer 3: Role account / catch-all risk
    const isRoleAccount = isRoleLocalPart(localPart);
    if (isRoleAccount) reasons.push('role_account');

    // Layers 4 & 5: Cached live DNS MX / Null MX / A-fallback / Provider fingerprint / SPF / DMARC / MTA-STS
    const dnsInfo = await dnsResolver.lookup(asciiDomain, { signal });

    if (dnsInfo.nullMx) reasons.push('null_mx_rfc7505');
    else if (dnsInfo.domainNotFound) reasons.push('domain_not_found');
    else if (dnsInfo.dnsTransientError) reasons.push('dns_lookup_error');
    else if (dnsInfo.hasMx) reasons.push('mx_found');
    else if (dnsInfo.hasAddressFallback) reasons.push('address_fallback_no_mx');
    else reasons.push('no_mx_record');

    if (dnsInfo.ambiguousNullMx) reasons.push('ambiguous_null_mx_present');

    if (dnsInfo.hasSpf) reasons.push('spf_present');
    else if (!dnsInfo.domainNotFound && !dnsInfo.nullMx) reasons.push('spf_missing');

    if (dnsInfo.hasDmarc) reasons.push(`dmarc_${dnsInfo.dmarcPolicy || 'present'}`);
    else if (!dnsInfo.domainNotFound && !dnsInfo.nullMx) reasons.push('dmarc_missing');

    if (dnsInfo.hasMtaSts === true) reasons.push('mta_sts_present');

    // Layer 6: Optional SSRF-safe SMTP RCPT TO probe (default OFF)
    let smtpStatus = 'skipped';
    let smtpDetail = null;

    if (enableSmtpProbe) {
        if (dnsInfo.hasMx && dnsInfo.mxHosts.length > 0 && !isDisposable && !dnsInfo.nullMx) {
            const smtpRes = await smtpProbeImpl({
                email: /** @type {string} */ (parsed.normalizedEmail),
                domain: asciiDomain,
                mxHost: dnsInfo.mxHosts[0],
                timeoutMs,
                signal,
                dnsLookup: options.smtpDnsLookup,
                createConnection: options.smtpCreateConnection,
            });
            smtpStatus = smtpRes.smtpStatus;
            smtpDetail = smtpRes.smtpDetail;
            reasons.push(`smtp_${smtpStatus}`);
        } else {
            smtpStatus = 'skipped';
            smtpDetail = isDisposable
                ? 'Skipped SMTP probe for disposable domain.'
                : 'Skipped SMTP probe because no valid MX host was found.';
        }
    }

    const { verdict, score } = computeVerdictAndScore({
        syntaxValid: true,
        isDisposable,
        isRoleAccount,
        didYouMean,
        hasMx: dnsInfo.hasMx,
        nullMx: dnsInfo.nullMx,
        hasAddressFallback: dnsInfo.hasAddressFallback,
        domainNotFound: dnsInfo.domainNotFound,
        dnsTransientError: dnsInfo.dnsTransientError,
        hasSpf: dnsInfo.hasSpf,
        hasDmarc: dnsInfo.hasDmarc,
        dmarcPolicy: dnsInfo.dmarcPolicy,
        hasMtaSts: dnsInfo.hasMtaSts,
        smtpStatus,
    });

    return {
        email: parsed.raw,
        normalizedEmail: parsed.normalizedEmail,
        localPart,
        domain: parsed.domain,
        asciiDomain,
        verdict,
        score,
        reasons,
        syntaxValid: true,
        isDisposable,
        isFreeProvider,
        isRoleAccount,
        didYouMean,
        hasMx: dnsInfo.hasMx,
        nullMx: dnsInfo.nullMx,
        hasAddressFallback: dnsInfo.hasAddressFallback,
        mxHosts: dnsInfo.mxHosts,
        emailProvider: dnsInfo.emailProvider,
        hasSpf: dnsInfo.hasSpf,
        spfRecord: dnsInfo.spfRecord,
        hasDmarc: dnsInfo.hasDmarc,
        dmarcPolicy: dnsInfo.dmarcPolicy,
        dmarcRecord: dnsInfo.dmarcRecord,
        hasMtaSts: dnsInfo.hasMtaSts,
        mtaStsRecord: dnsInfo.mtaStsRecord,
        smtpStatus,
        smtpDetail,
        dnsCached: dnsInfo.cached,
        checkedAt,
    };
}
