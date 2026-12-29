import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { BillingQueue } from '../src/billing.js';
import { createCachedDnsResolver } from '../src/dns-resolver.js';
import { BillingError, PaymentRequiredError, ValidationError } from '../src/errors.js';
import { runVerificationPipeline } from '../src/service.js';
import { openStateStore, validateStateKey } from '../src/state-store.js';

function makeStaticDns() {
    return createCachedDnsResolver({
        resolver: {
            resolveMx: async () => [{ priority: 1, exchange: 'aspmx.l.google.com' }],
            resolveTxt: async () => [['v=spf1 include:_spf.google.com ~all']],
        },
    });
}

describe('Batch streaming pipeline & billing guarantees', () => {
    it('skips blank rows at $0 cost, streams chunks without collectRecords, and deduplicates', async () => {
        const pushedChunks = [];
        const charges = [];
        const billing = new BillingQueue({
            failClosed: true,
            chargeImpl: async ({ eventName, count }) => {
                charges.push({ eventName, count });
                return { chargedCount: count, eventChargeLimitReached: false };
            },
        });

        const { results, runSummary } = await runVerificationPipeline(
            {
                emails: ['a@stripe.com', '', '   ', 'b@stripe.com', 'A@STRIPE.COM', 'c@stripe.com'],
                pushChunkSize: 2,
                concurrency: 2,
            },
            {
                billing,
                isStandby: false,
                collectRecords: false,
                pushRecords: async (chunk) => pushedChunks.push(chunk),
                dnsResolver: makeStaticDns(),
            },
        );

        assert.equal(results.length, 0, 'collectRecords:false must not retain records');
        assert.equal(runSummary.blankSkipped, 2);
        assert.equal(runSummary.duplicatesSkipped, 1);
        assert.equal(runSummary.emittedCount, 3);
        assert.deepEqual(pushedChunks.map((c) => c.length), [2, 1]);
        assert.deepEqual(charges, [
            { eventName: 'email-verified', count: 2 },
            { eventName: 'email-verified', count: 1 },
        ]);
    });

    it('delivers only 1 paid final record on { chargedCount: 1, eventChargeLimitReached: true }', async () => {
        const pushed = [];
        const billing = new BillingQueue({
            failClosed: true,
            chargeImpl: async () => ({ chargedCount: 1, eventChargeLimitReached: true }),
        });

        const { runSummary } = await runVerificationPipeline(
            {
                emails: ['a@stripe.com', 'b@stripe.com', 'c@stripe.com', 'd@stripe.com'],
                pushChunkSize: 4,
            },
            {
                billing,
                isStandby: false,
                collectRecords: false,
                pushRecords: async (chunk) => pushed.push(...chunk),
                dnsResolver: makeStaticDns(),
            },
        );

        assert.equal(pushed.length, 1);
        assert.equal(runSummary.emittedCount, 1);
        assert.equal(runSummary.budgetLimitReached, true);
    });

    it('throws BillingError and pushes zero unpaid records on chargeError', async () => {
        const pushed = [];
        const billing = new BillingQueue({
            failClosed: true,
            chargeImpl: async () => { throw new Error('charge boom'); },
        });

        await assert.rejects(
            () => runVerificationPipeline(
                { emails: ['a@stripe.com', 'b@stripe.com'] },
                {
                    billing,
                    isStandby: false,
                    collectRecords: false,
                    pushRecords: async (chunk) => pushed.push(...chunk),
                    dnsResolver: makeStaticDns(),
                },
            ),
            BillingError,
        );
        assert.equal(pushed.length, 0);
    });

    it('throws BillingError on unflagged zero for actor-start or email-verified', async () => {
        const bStart = new BillingQueue({
            failClosed: true,
            chargeImpl: async () => ({ chargedCount: 0, eventChargeLimitReached: false }),
        });
        await assert.rejects(
            () => runVerificationPipeline(
                { emails: ['a@stripe.com'] },
                { billing: bStart, isStandby: true, chargeActorStart: true, dnsResolver: makeStaticDns() },
            ),
            BillingError,
        );

        const pushed = [];
        await assert.rejects(
            () => runVerificationPipeline(
                { emails: ['a@stripe.com'] },
                { billing: bStart, isStandby: false, collectRecords: false, pushRecords: async (c) => pushed.push(...c), dnsResolver: makeStaticDns() },
            ),
            BillingError,
        );
        assert.equal(pushed.length, 0);
    });

    it('throws PaymentRequiredError (402) when actor-start returns { chargedCount: 1, eventChargeLimitReached: true }', async () => {
        const bLimit = new BillingQueue({
            failClosed: true,
            chargeImpl: async () => ({ chargedCount: 1, eventChargeLimitReached: true }),
        });
        await assert.rejects(
            () => runVerificationPipeline(
                { emails: ['a@stripe.com'] },
                { billing: bLimit, isStandby: true, chargeActorStart: true, dnsResolver: makeStaticDns() },
            ),
            PaymentRequiredError,
        );
    });

    it('rejects non-string email entries and canonicalizes IDN punycode + trailing dots for dedup', async () => {
        const billing = new BillingQueue({
            failClosed: true,
            chargeImpl: async ({ count }) => ({ chargedCount: count, eventChargeLimitReached: false }),
        });

        await assert.rejects(
            () => runVerificationPipeline(
                { emails: ['a@stripe.com', 123] },
                { billing, dnsResolver: makeStaticDns() },
            ),
            ValidationError,
        );

        const idnRun = await runVerificationPipeline(
            { emails: ['User@München.DE.', 'user@xn--mnchen-3ya.de'] },
            { billing, collectRecords: true, dnsResolver: makeStaticDns() },
        );
        assert.equal(idnRun.runSummary.duplicatesSkipped, 1);
        assert.equal(idnRun.runSummary.emittedCount, 1);
    });
});

describe('Persistent named KV store stateKey validation', () => {
    it('rejects RUN_SUMMARY, INPUT, OUTPUT, bad charsets, and Standby mode', () => {
        assert.throws(() => validateStateKey('RUN_SUMMARY'), ValidationError);
        assert.throws(() => validateStateKey('run_summary'), ValidationError);
        assert.throws(() => validateStateKey('INPUT'), ValidationError);
        assert.throws(() => validateStateKey('OUTPUT'), ValidationError);
        assert.throws(() => validateStateKey('bad key/with slash'), ValidationError);
        assert.throws(() => validateStateKey('a'.repeat(65)), ValidationError);
        assert.throws(() => validateStateKey('daily-batch-1', { isStandby: true }), ValidationError);
        assert.equal(validateStateKey('daily-batch_2026.01'), 'daily-batch_2026.01');
    });

    it('opens named store "bulk-email-verifier-state", persists seen emails, and skips them on rerun', async () => {
        let setCalls = 0;
        const backing = new Map();
        let openedName = null;
        const openStoreImpl = async (name) => {
            openedName = name;
            return {
                getValue: async (k) => backing.get(k) ?? null,
                setValue: async (k, v) => { setCalls++; backing.set(k, v); },
            };
        };

        const store1 = await openStateStore('crm-sync-01', { openStoreImpl });
        assert.equal(openedName, 'bulk-email-verifier-state');
        await store1.load();
        // Clean save before any marks must be a no-op
        await store1.save();
        assert.equal(setCalls, 0);

        const billing1 = new BillingQueue({
            failClosed: true,
            chargeImpl: async ({ count }) => ({ chargedCount: count, eventChargeLimitReached: false }),
        });

        const run1 = await runVerificationPipeline(
            { emails: ['alice@stripe.com', 'bob@stripe.com'] },
            { billing: billing1, collectRecords: true, dnsResolver: makeStaticDns(), stateStore: store1 },
        );
        assert.equal(run1.runSummary.emittedCount, 2);
        assert.equal(store1.isDirty(), true);
        await store1.save();
        assert.equal(setCalls, 1);
        assert.equal(store1.isDirty(), false);
        // Second save with no new marks must be a no-op
        await store1.save();
        assert.equal(setCalls, 1);

        // Second run with overlapping email should skip alice@stripe.com free
        const store2 = await openStateStore('crm-sync-01', { openStoreImpl });
        await store2.load();
        const run2 = await runVerificationPipeline(
            { emails: ['ALICE@stripe.com', 'carol@stripe.com'] },
            { billing: billing1, collectRecords: true, dnsResolver: makeStaticDns(), stateStore: store2 },
        );
        assert.equal(run2.runSummary.stateSkipped, 1);
        assert.equal(run2.runSummary.emittedCount, 1);
        assert.equal(run2.results[0].normalizedEmail, 'carol@stripe.com');

        // Truncation cap exposure + dirty flipped true when truncated changes false -> true
        let tinySetCalls = 0;
        const tinyStore = await openStateStore('tiny-cap', {
            openStoreImpl: async () => ({
                getValue: async () => null,
                setValue: async () => { tinySetCalls++; },
            }),
            maxStoredEmails: 1,
        });
        await tinyStore.load();
        tinyStore.mark('one@stripe.com');
        await tinyStore.save();
        assert.equal(tinySetCalls, 1);
        assert.equal(tinyStore.isDirty(), false);
        tinyStore.mark('two@stripe.com'); // flips truncated false -> true
        assert.equal(tinyStore.isTruncated(), true);
        assert.equal(tinyStore.isDirty(), true);
        await tinyStore.save();
        assert.equal(tinySetCalls, 2);
        assert.equal(tinyStore.size(), 1);

        // Concurrent mutation during async save keeps dirty=true so the new entry is persisted on next save
        let releaseFirstSave;
        let savedSnapshots = [];
        const racingStore = await openStateStore('race-cap', {
            openStoreImpl: async () => ({
                getValue: async () => null,
                setValue: async (_k, v) => {
                    savedSnapshots.push(v.seenEmails);
                    if (savedSnapshots.length === 1) {
                        await new Promise((r) => { releaseFirstSave = r; });
                    }
                },
            }),
        });
        await racingStore.load();
        racingStore.mark('first@stripe.com');
        const p1 = racingStore.save();
        // Wait until first setValue is in flight
        while (!releaseFirstSave) await new Promise((r) => setTimeout(r, 1));
        racingStore.mark('second@stripe.com');
        const p2 = racingStore.save();
        releaseFirstSave();
        await Promise.all([p1, p2]);
        assert.equal(savedSnapshots.length, 2, 'Mutation during save must trigger second serialized write');
        assert.deepEqual(savedSnapshots[1], ['first@stripe.com', 'second@stripe.com']);
        assert.equal(racingStore.isDirty(), false);
    });
});
