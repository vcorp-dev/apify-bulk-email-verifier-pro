import {
    DEFAULT_CONCURRENCY,
    DEFAULT_PUSH_CHUNK_SIZE,
    DEFAULT_TIMEOUT_MS,
    MAX_BATCH_EMAILS,
    MAX_CONCURRENCY,
    MAX_PUSH_CHUNK_SIZE,
    MAX_STANDBY_EMAILS,
    MAX_TIMEOUT_MS,
    MIN_CONCURRENCY,
    MIN_TIMEOUT_MS,
    PPE_EVENTS,
} from './config.js';
import { createCachedDnsResolver } from './dns-resolver.js';
import { BillingError, PaymentRequiredError, ValidationError } from './errors.js';
import { canonicalizeEmailKey, verifySingleEmail } from './verifier.js';

function clampInt(val, min, max, fallback) {
    if (val === undefined || val === null || val === '') return fallback;
    const n = Number.parseInt(String(val), 10);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(min, Math.min(max, n));
}

/**
 * Validates and normalizes pipeline input options.
 * Blank/whitespace-only entries are filtered out at $0 billing cost.
 *
 * @param {any} input
 * @param {{ isStandby?: boolean }} [opts]
 */
export function normalizeVerificationInput(input, opts = {}) {
    if (!input || typeof input !== 'object') {
        throw new ValidationError('Input must be a JSON object with an "emails" array.');
    }

    if (!Array.isArray(input.emails)) {
        throw new ValidationError('"emails" must be an array of email strings.');
    }

    const maxAllowed = opts.isStandby ? MAX_STANDBY_EMAILS : MAX_BATCH_EMAILS;
    if (input.emails.length > maxAllowed) {
        throw new ValidationError(
            `Too many emails (${input.emails.length}). Maximum allowed is ${maxAllowed} per ${opts.isStandby ? 'Standby request' : 'batch run'}.`,
            { received: input.emails.length, maxAllowed },
        );
    }

    const deduplicate = input.deduplicate !== false;
    const concurrency = clampInt(input.concurrency, MIN_CONCURRENCY, MAX_CONCURRENCY, DEFAULT_CONCURRENCY);
    const timeoutMs = clampInt(input.timeoutMs, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS, DEFAULT_TIMEOUT_MS);
    const checkMtaSts = Boolean(input.checkMtaSts);
    const enableSmtpProbe = Boolean(input.enableSmtpProbe);
    const chunkSize = clampInt(input.pushChunkSize, 1, MAX_PUSH_CHUNK_SIZE, DEFAULT_PUSH_CHUNK_SIZE);

    let blankSkipped = 0;
    let duplicatesSkipped = 0;
    const seen = new Set();
    /** @type {string[]} */
    const emails = [];

    for (let i = 0; i < input.emails.length; i++) {
        const item = input.emails[i];
        if (typeof item !== 'string') {
            throw new ValidationError(`Invalid email entry at index ${i}: expected a string.`, { index: i });
        }
        const raw = item.trim();
        if (!raw) {
            blankSkipped++;
            continue;
        }
        if (deduplicate) {
            const key = canonicalizeEmailKey(raw);
            if (seen.has(key)) {
                duplicatesSkipped++;
                continue;
            }
            seen.add(key);
        }
        emails.push(raw);
    }

    return {
        emails,
        totalSubmitted: input.emails.length,
        blankSkipped,
        duplicatesSkipped,
        deduplicate,
        concurrency,
        timeoutMs,
        checkMtaSts,
        enableSmtpProbe,
        chunkSize,
    };
}

/**
 * Executes the 6-layer bulk email verification pipeline.
 *
 * Modes:
 * - Batch (`collectRecords: false`): streams verified records through `BillingQueue` and
 *   chunked `pushRecords(chunk)` calls (100–250 records) without accumulating all records in RAM.
 * - Standby/Sync (`collectRecords: true`): returns `results` array directly after charging.
 *
 * Fail-closed billing guarantees:
 * - Never pushes or returns uncharged records when `chargeError` occurs or `chargedCount < chunk.length`.
 * - Honors `{ chargedCount: 1, eventChargeLimitReached: true }`: latches limit AND delivers that 1 paid final record!
 * - Throws `BillingError` on `chargeError` so callers map cleanly to HTTP 503 / MCP `isError: true` / batch exit 1.
 *
 * @param {any} input
 * @param {{
 *   billing: import('./billing.js').BillingQueue,
 *   isStandby?: boolean,
 *   collectRecords?: boolean,
 *   pushRecords?: (records: any[]) => Promise<void>,
 *   chargeActorStart?: boolean,
 *   requestId?: string | null,
 *   dnsResolver?: ReturnType<typeof createCachedDnsResolver>,
 *   smtpProbeImpl?: any,
 *   smtpDnsLookup?: any,
 *   smtpCreateConnection?: any,
 *   stateStore?: { has: (email: string) => boolean, mark: (email: string) => void } | null,
 *   onSnapshotReady?: (fn: () => any) => void,
 * }} options
 */
export async function runVerificationPipeline(input, options) {
    const startedAt = new Date().toISOString();
    const isStandby = Boolean(options.isStandby);
    const collectRecords = options.collectRecords !== false;
    const pushRecords = options.pushRecords ?? null;
    const billing = options.billing;
    const requestId = options.requestId ?? null;
    const stateStore = options.stateStore ?? null;

    const normalized = normalizeVerificationInput(input, { isStandby });

    // Skip emails already processed in persistent batch state store (no re-billing).
    let stateSkipped = 0;
    const queue = [];
    for (const email of normalized.emails) {
        if (stateStore && stateStore.has(canonicalizeEmailKey(email))) {
            stateSkipped++;
            continue;
        }
        queue.push(email);
    }

    const dnsResolver = options.dnsResolver ?? createCachedDnsResolver({
        timeoutMs: normalized.timeoutMs,
        checkMtaSts: normalized.checkMtaSts,
    });

    const stats = {
        startedAt,
        finishedAt: null,
        totalSubmitted: normalized.totalSubmitted,
        blankSkipped: normalized.blankSkipped,
        duplicatesSkipped: normalized.duplicatesSkipped,
        stateSkipped,
        stateTruncated: Boolean(stateStore?.isTruncated?.()),
        processedCount: 0,
        emittedCount: 0,
        verdicts: {
            valid: 0,
            risky: 0,
            invalid: 0,
            unknown: 0,
        },
        disposableCount: 0,
        freeProviderCount: 0,
        roleAccountCount: 0,
        typoSuggestionCount: 0,
        budgetLimitReached: false,
        chargeError: null,
        dnsStats: null,
        billing: null,
    };

    const collectedResults = collectRecords ? [] : null;
    /** @type {any[]} */
    let pendingBuffer = [];
    let abortRun = false;
    let thrownError = null;

    const buildSummary = () => ({
        ...stats,
        stateTruncated: Boolean(stateStore?.isTruncated?.()),
        finishedAt: stats.finishedAt || new Date().toISOString(),
        dnsStats: dnsResolver.getStats(),
        billing: billing.getStats(requestId),
    });

    if (options.onSnapshotReady) {
        options.onSnapshotReady(buildSummary);
    }

    // Charge actor-start if requested (e.g. Standby REST/MCP).
    if (options.chargeActorStart) {
        const startCharge = await billing.charge(PPE_EVENTS.ACTOR_START, 1, { requestId });
        if (startCharge.chargeError) {
            stats.chargeError = startCharge.chargeError;
            throw new BillingError(`Billing failed on actor-start: ${startCharge.chargeError}`);
        }
        if (startCharge.eventChargeLimitReached) {
            stats.budgetLimitReached = true;
            throw new PaymentRequiredError(
                'Apify Actor charge limit reached on actor-start. Increase maxTotalChargeUsd to continue.',
                { billing: billing.getStats(requestId) },
            );
        }
        if (startCharge.chargedCount < 1) {
            const msg = 'Billing returned 0 charged events for actor-start without charge limit flag.';
            stats.chargeError = msg;
            throw new BillingError(msg, { billing: billing.getStats(requestId) });
        }
    }

    let flushChain = Promise.resolve();

    async function flushBufferInternal(force = false) {
        if (pendingBuffer.length === 0) return;
        if (!force && pendingBuffer.length < normalized.chunkSize) return;

        // Slice at most chunkSize items for atomic billing + push
        while (pendingBuffer.length > 0 && (force || pendingBuffer.length >= normalized.chunkSize)) {
            const batch = pendingBuffer.splice(0, normalized.chunkSize);
            if (batch.length === 0) break;

            const chargeRes = await billing.charge(PPE_EVENTS.EMAIL_VERIFIED, batch.length, { requestId });

            if (chargeRes.chargeError) {
                stats.chargeError = chargeRes.chargeError;
                abortRun = true;
                pendingBuffer = [];
                thrownError = new BillingError(
                    `Billing failed for "${PPE_EVENTS.EMAIL_VERIFIED}": ${chargeRes.chargeError}`,
                    { billing: billing.getStats(requestId) },
                );
                return;
            }

            // Fail-closed: unflagged zero without eventChargeLimitReached is a BillingError (503 / exit 1).
            if (!chargeRes.eventChargeLimitReached && chargeRes.chargedCount < 1) {
                const msg = `Billing returned 0 charged events for "${PPE_EVENTS.EMAIL_VERIFIED}" without charge limit flag.`;
                stats.chargeError = msg;
                abortRun = true;
                pendingBuffer = [];
                thrownError = new BillingError(msg, { billing: billing.getStats(requestId) });
                return;
            }

            if (chargeRes.eventChargeLimitReached) {
                stats.budgetLimitReached = true;
                abortRun = true;
                pendingBuffer = [];
            }

            const allowedCount = Math.max(0, Math.min(batch.length, chargeRes.chargedCount));
            const deliverable = batch.slice(0, allowedCount);

            if (deliverable.length > 0) {
                if (pushRecords) {
                    await pushRecords(deliverable);
                }
                if (collectedResults) {
                    collectedResults.push(...deliverable);
                }
                for (const rec of deliverable) {
                    stats.emittedCount++;
                    if (stats.verdicts[rec.verdict] !== undefined) {
                        stats.verdicts[rec.verdict]++;
                    }
                    if (rec.isDisposable) stats.disposableCount++;
                    if (rec.isFreeProvider) stats.freeProviderCount++;
                    if (rec.isRoleAccount) stats.roleAccountCount++;
                    if (rec.didYouMean) stats.typoSuggestionCount++;
                    if (stateStore) {
                        stateStore.mark(canonicalizeEmailKey(rec.normalizedEmail || rec.email));
                    }
                }
            }

            if (chargeRes.eventChargeLimitReached || allowedCount < batch.length) {
                stats.budgetLimitReached = true;
                abortRun = true;
                pendingBuffer = [];
                return;
            }
        }
    }

    function scheduleFlush(force = false) {
        const task = flushChain.then(() => flushBufferInternal(force));
        flushChain = task.catch(() => {});
        return task;
    }

    let cursor = 0;
    const workerCount = Math.min(normalized.concurrency, Math.max(1, queue.length));

    async function worker() {
        while (!abortRun && !billing.isLimitReached(requestId)) {
            const idx = cursor++;
            if (idx >= queue.length) break;
            const email = queue[idx];

            const result = await verifySingleEmail(email, {
                dnsResolver,
                enableSmtpProbe: normalized.enableSmtpProbe,
                timeoutMs: normalized.timeoutMs,
                signal: options.signal,
                smtpProbeImpl: options.smtpProbeImpl,
                smtpDnsLookup: options.smtpDnsLookup,
                smtpCreateConnection: options.smtpCreateConnection,
            });

            if (abortRun) break;

            stats.processedCount++;
            pendingBuffer.push(result);

            if (pendingBuffer.length >= normalized.chunkSize) {
                await scheduleFlush(false);
            }
        }
    }

    const workers = [];
    for (let i = 0; i < workerCount; i++) {
        workers.push(worker());
    }
    await Promise.all(workers);

    if (!abortRun && pendingBuffer.length > 0) {
        await scheduleFlush(true);
    } else {
        await flushChain;
    }

    stats.finishedAt = new Date().toISOString();
    const runSummary = buildSummary();

    if (thrownError) {
        throw thrownError;
    }

    return {
        results: collectedResults ?? [],
        runSummary,
    };
}
