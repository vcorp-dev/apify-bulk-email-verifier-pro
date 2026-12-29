import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
    BillingQueue,
    SharedFreeTierBudget,
    buildIdempotencyKey,
    extractActorRequestId,
} from '../src/billing.js';
import { RateLimitError, ValidationError } from '../src/errors.js';

describe('x-actor-request-id anti-spoofing', () => {
    it('reads ONLY x-actor-request-id and ignores client x-request-id', () => {
        const id = extractActorRequestId({ 'x-request-id': 'spoofed-123' }, { requireHeader: false });
        assert.equal(id, null);

        assert.throws(
            () => extractActorRequestId({ 'x-request-id': 'spoofed-123' }, { requireHeader: true }),
            ValidationError,
        );

        const real = extractActorRequestId(
            { 'x-actor-request-id': 'apify-req_123:abc', 'x-request-id': 'spoofed-999' },
            { requireHeader: true },
        );
        assert.equal(real, 'apify-req_123:abc');
    });

    it('rejects invalid characters, leading/trailing whitespace, overly long values, and duplicate header arrays', () => {
        assert.throws(() => extractActorRequestId({ 'x-actor-request-id': 'bad id with spaces' }));
        assert.throws(() => extractActorRequestId({ 'x-actor-request-id': ' leading' }));
        assert.throws(() => extractActorRequestId({ 'x-actor-request-id': 'trailing ' }));
        assert.throws(() => extractActorRequestId({ 'x-actor-request-id': 'a'.repeat(129) }));
        assert.throws(() => extractActorRequestId({ 'x-actor-request-id': ['one', 'two'] }));
    });
});

describe('Fail-closed BillingQueue', () => {
    it('treats missing, non-finite, negative, float, and unflagged-zero chargedCount as 0 with chargeError when failClosed=true', async () => {
        for (const bad of [{}, { chargedCount: Number.NaN }, { chargedCount: -3 }, { chargedCount: 0.5 }, { chargedCount: 1.9 }, { chargedCount: 0, eventChargeLimitReached: false }]) {
            const b = new BillingQueue({
                failClosed: true,
                chargeImpl: async () => bad,
            });
            const r = await b.charge('email-verified', 5);
            assert.equal(r.chargedCount, 0, `Expected chargedCount=0 for ${JSON.stringify(bad)}`);
            assert.ok(r.chargeError, `Expected chargeError for ${JSON.stringify(bad)}`);
        }
    });

    it('returns chargedCount=0 and chargeError on thrown error when failClosed=true', async () => {
        const b = new BillingQueue({
            failClosed: true,
            chargeImpl: async () => { throw new Error('billing API down'); },
        });
        const r = await b.charge('actor-start', 1);
        assert.equal(r.chargedCount, 0);
        assert.equal(r.chargeError, 'billing API down');
    });

    it('latches limit on { chargedCount: 1, eventChargeLimitReached: true } and delivers that paid record', async () => {
        let calls = 0;
        const b = new BillingQueue({
            failClosed: true,
            chargeImpl: async () => {
                calls++;
                return { chargedCount: 1, eventChargeLimitReached: true };
            },
        });
        const first = await b.charge('email-verified', 5);
        assert.equal(first.chargedCount, 1);
        assert.equal(first.eventChargeLimitReached, true);
        assert.equal(b.isLimitReached(), true);

        const second = await b.charge('email-verified', 5);
        assert.equal(second.chargedCount, 0);
        assert.equal(second.eventChargeLimitReached, true);
        assert.equal(calls, 1, 'Subsequent charge after limit latched must not invoke chargeImpl');
    });

    it('generates unique idempotencyKeys using full crypto.randomUUID() + sequence index', async () => {
        const keys = [];
        const b = new BillingQueue({
            failClosed: true,
            chargeImpl: async ({ idempotencyKey, count }) => {
                keys.push(idempotencyKey);
                return { chargedCount: count, eventChargeLimitReached: false };
            },
        });
        await Promise.all([
            b.charge('email-verified', 1, { requestId: 'req-1' }),
            b.charge('email-verified', 1, { requestId: 'req-1' }),
            b.charge('email-verified', 1, { requestId: 'req-1' }),
        ]);
        assert.equal(new Set(keys).size, 3);
        assert.match(keys[0], /^bev:req-1:email-verified:[0-9a-f-]{36}:0$/);
        assert.match(keys[1], /^bev:req-1:email-verified:[0-9a-f-]{36}:1$/);
        assert.match(keys[2], /^bev:req-1:email-verified:[0-9a-f-]{36}:2$/);

        const standaloneKey = buildIdempotencyKey('actor-start', 42);
        assert.match(standaloneKey, /^bev:actor-start:[0-9a-f-]{36}:42$/);
    });

    it('passes requestId to chargeImpl and isolates limit latches per requestId in Standby', async () => {
        const seen = [];
        const b = new BillingQueue({
            failClosed: true,
            chargeImpl: async (opts) => {
                seen.push(opts);
                if (opts.requestId === 'tenant-a') {
                    return { chargedCount: 1, eventChargeLimitReached: true };
                }
                return { chargedCount: opts.count, eventChargeLimitReached: false };
            },
        });

        const a1 = await b.charge('email-verified', 3, { requestId: 'tenant-a' });
        assert.equal(a1.chargedCount, 1);
        assert.equal(a1.eventChargeLimitReached, true);
        assert.equal(b.isLimitReached('tenant-a'), true);
        assert.equal(b.isLimitReached('tenant-b'), false);

        const b1 = await b.charge('email-verified', 2, { requestId: 'tenant-b' });
        assert.equal(b1.chargedCount, 2);
        assert.equal(b1.eventChargeLimitReached, false);

        assert.equal(seen[0].requestId, 'tenant-a');
        assert.equal(seen[1].requestId, 'tenant-b');
        assert.equal(b.getStats('tenant-a').limitReached, true);
        assert.equal(b.getStats('tenant-b').limitReached, false);
        assert.equal(b.getStats('tenant-a').chargedByEvent['email-verified'], 1);
        assert.equal(b.getStats('tenant-b').chargedByEvent['email-verified'], 2);
        assert.equal(b.getStats().limitReached, false, 'Global/batch limit must stay false');
    });
});

describe('SharedFreeTierBudget', () => {
    it('enforces per-client and global limits across shared callers and resets after window', () => {
        let now = 1_000_000;
        const budget = new SharedFreeTierBudget({
            maxPerClient: 3,
            maxGlobal: 4,
            windowMs: 10_000,
            now: () => now,
        });

        budget.consume('ip-a', 2);
        budget.consume('ip-a', 1);
        assert.throws(() => budget.consume('ip-a', 1), RateLimitError);

        budget.consume('ip-b', 1);
        assert.throws(() => budget.consume('ip-c', 1), RateLimitError); // global cap 4 reached

        now += 10_001;
        const res = budget.consume('ip-a', 2);
        assert.equal(res.remainingClient, 1);

        // Explicit 0 disables free tier completely
        const zeroBudget = new SharedFreeTierBudget({ maxPerClient: 0, maxGlobal: 0, windowMs: 10_000 });
        assert.equal(zeroBudget.maxPerClient, 0);
        assert.throws(() => zeroBudget.consume('ip-z', 1), RateLimitError);
    });
});
