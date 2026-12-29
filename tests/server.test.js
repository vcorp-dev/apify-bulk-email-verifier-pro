import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { BillingQueue, SharedFreeTierBudget } from '../src/billing.js';
import { resolveServerPort } from '../src/config.js';
import { createCachedDnsResolver } from '../src/dns-resolver.js';
import { createHttpServer } from '../src/http-server.js';

function makeStaticDns() {
    return createCachedDnsResolver({
        resolver: {
            resolveMx: async () => [{ priority: 1, exchange: 'aspmx.l.google.com' }],
            resolveTxt: async () => [['v=spf1 include:_spf.google.com ~all']],
        },
    });
}

async function withServer(options, fn) {
    const server = createHttpServer({ dnsResolver: makeStaticDns(), ...options });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    const baseUrl = `http://127.0.0.1:${addr.port}`;
    try {
        await fn(baseUrl);
    } finally {
        await new Promise((resolve) => server.close(resolve));
    }
}

async function mcpCall(baseUrl, body, headers = {}) {
    return fetch(`${baseUrl}/mcp`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json, text/event-stream',
            ...headers,
        },
        body: JSON.stringify(body),
    });
}

function parseMcpBody(text, contentType = '') {
    if (contentType.includes('text/event-stream')) {
        const dataLines = text
            .split('\n')
            .filter((l) => l.startsWith('data:'))
            .map((l) => l.slice(5).trim())
            .filter(Boolean);
        return JSON.parse(dataLines[dataLines.length - 1]);
    }
    return JSON.parse(text);
}

describe('Port precedence & CORS', () => {
    it('gives ACTOR_WEB_SERVER_PORT precedence over ACTOR_STANDBY_PORT and PORT', () => {
        assert.equal(resolveServerPort({ ACTOR_WEB_SERVER_PORT: '8080', ACTOR_STANDBY_PORT: '4321', PORT: '3000' }), 8080);
        assert.equal(resolveServerPort({ ACTOR_STANDBY_PORT: '4321', PORT: '3000' }), 4321);
        assert.equal(resolveServerPort({ PORT: '3000' }), 3000);
        assert.equal(resolveServerPort({}, 5555), 5555);
    });

    it('includes Mcp-Protocol-Version in CORS headers', async () => {
        await withServer({ isStandby: false, isAtHome: false }, async (baseUrl) => {
            const res = await fetch(`${baseUrl}/mcp`, { method: 'OPTIONS' });
            assert.equal(res.status, 204);
            const allowHeaders = res.headers.get('access-control-allow-headers') || '';
            assert.match(allowHeaders, /Mcp-Protocol-Version/i);
        });
    });
});

describe('Readiness probe scoping & pre-body SERVER_API_KEY auth', () => {
    it('honors readiness probe ONLY on GET / and GET /health', async () => {
        await withServer({ isStandby: true, isAtHome: true }, async (baseUrl) => {
            const ok1 = await fetch(`${baseUrl}/`, { headers: { 'x-apify-container-server-readiness-probe': '1' } });
            assert.equal(ok1.status, 200);
            const ok2 = await fetch(`${baseUrl}/health`, { headers: { 'x-apify-container-server-readiness-probe': '1' } });
            assert.equal(ok2.status, 200);

            const denied = await fetch(`${baseUrl}/v1/verify`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'x-apify-container-server-readiness-probe': '1',
                },
                body: JSON.stringify({ emails: ['a@stripe.com'] }),
            });
            assert.equal(denied.status, 400, 'Readiness probe must NOT bypass x-actor-request-id on /v1/verify');
        });
    });

    it('rejects empty SERVER_API_KEY="" and invalid keys pre-body-parse', async () => {
        await withServer({ isStandby: false, isAtHome: false, serverApiKey: '' }, async (baseUrl) => {
            const res = await fetch(`${baseUrl}/v1/verify`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: '{invalid-json', // proves pre-body rejection happens before JSON parse
            });
            assert.equal(res.status, 401);
        });

        await withServer({ isStandby: false, isAtHome: false, serverApiKey: 'secret-token' }, async (baseUrl) => {
            const bad = await fetch(`${baseUrl}/v1/verify`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Authorization: 'Bearer wrong' },
                body: '{invalid-json',
            });
            assert.equal(bad.status, 401);

            const good = await fetch(`${baseUrl}/v1/verify`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Authorization: 'Bearer secret-token' },
                body: JSON.stringify({ emails: ['a@stripe.com'] }),
            });
            assert.equal(good.status, 200);
        });
    });
});

describe('Standby x-actor-request-id, caps, chargeError (503 / MCP isError), and SharedFreeTierBudget', () => {
    it('enforces x-actor-request-id (400) in isAtHome Standby and ignores x-request-id', async () => {
        const billing = new BillingQueue({
            failClosed: true,
            chargeImpl: async ({ count }) => ({ chargedCount: count, eventChargeLimitReached: false }),
        });

        await withServer({ isStandby: true, isAtHome: true, billing }, async (baseUrl) => {
            const spoofed = await fetch(`${baseUrl}/v1/verify`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'x-request-id': 'spoof' },
                body: JSON.stringify({ emails: ['a@stripe.com'] }),
            });
            assert.equal(spoofed.status, 400);

            const ok = await fetch(`${baseUrl}/v1/verify`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'x-actor-request-id': 'plat-req-1' },
                body: JSON.stringify({ emails: ['a@stripe.com'] }),
            });
            assert.equal(ok.status, 200);

            const tooMany = await fetch(`${baseUrl}/v1/verify`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'x-actor-request-id': 'plat-req-2' },
                body: JSON.stringify({ emails: Array.from({ length: 101 }, (_, i) => `u${i}@stripe.com`) }),
            });
            assert.equal(tooMany.status, 400);
        });
    });

    it('returns HTTP 503 on REST chargeError and isError:true on MCP chargeError', async () => {
        const billing = new BillingQueue({
            failClosed: true,
            chargeImpl: async () => { throw new Error('Apify billing outage'); },
        });

        await withServer({ isStandby: true, isAtHome: true, billing }, async (baseUrl) => {
            const restRes = await fetch(`${baseUrl}/v1/verify`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'x-actor-request-id': 'req-err-1' },
                body: JSON.stringify({ emails: ['a@stripe.com'] }),
            });
            assert.equal(restRes.status, 503);

            const mcpRes = await mcpCall(baseUrl, {
                jsonrpc: '2.0',
                id: 1,
                method: 'tools/call',
                params: { name: 'verify_email', arguments: { email: 'a@stripe.com' } },
            }, { 'x-actor-request-id': 'req-err-2' });
            assert.equal(mcpRes.status, 200);
            const mcpJson = parseMcpBody(await mcpRes.text(), mcpRes.headers.get('content-type') || '');
            assert.equal(mcpJson.result.isError, true);
            assert.match(mcpJson.result.content[0].text, /BILLING_ERROR/);
        });
    });

    it('shares SharedFreeTierBudget across REST /v1/verify AND MCP verify_email + verify_emails_batch', async () => {
        const freeTierBudget = new SharedFreeTierBudget({ maxPerClient: 3, maxGlobal: 10, windowMs: 60_000 });
        const billing = new BillingQueue({
            failClosed: false,
            chargeImpl: async ({ count }) => ({ chargedCount: count, eventChargeLimitReached: false }),
        });

        await withServer({ isStandby: false, isAtHome: false, freeTierBudget, billing }, async (baseUrl) => {
            // 1) REST consumes 1
            const r1 = await fetch(`${baseUrl}/v1/verify`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ emails: ['one@stripe.com'] }),
            });
            assert.equal(r1.status, 200);

            // 2) MCP verify_email consumes 1 (total 2)
            const m1 = await mcpCall(baseUrl, {
                jsonrpc: '2.0',
                id: 1,
                method: 'tools/call',
                params: { name: 'verify_email', arguments: { email: 'two@stripe.com' } },
            });
            const m1Json = parseMcpBody(await m1.text(), m1.headers.get('content-type') || '');
            assert.equal(Boolean(m1Json.result.isError), false);

            // 3) MCP verify_emails_batch consumes 1 (total 3)
            const m2 = await mcpCall(baseUrl, {
                jsonrpc: '2.0',
                id: 2,
                method: 'tools/call',
                params: { name: 'verify_emails_batch', arguments: { emails: ['three@stripe.com'] } },
            });
            const m2Json = parseMcpBody(await m2.text(), m2.headers.get('content-type') || '');
            assert.equal(Boolean(m2Json.result.isError), false);

            // 4) Next REST call exceeds budget -> 429
            const r2 = await fetch(`${baseUrl}/v1/verify`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ emails: ['four@stripe.com'] }),
            });
            assert.equal(r2.status, 429);

            // 5) Next MCP call also exceeds shared budget -> isError: true
            const m3 = await mcpCall(baseUrl, {
                jsonrpc: '2.0',
                id: 3,
                method: 'tools/call',
                params: { name: 'verify_email', arguments: { email: 'five@stripe.com' } },
            });
            const m3Json = parseMcpBody(await m3.text(), m3.headers.get('content-type') || '');
            assert.equal(m3Json.result.isError, true);
            assert.match(m3Json.result.content[0].text, /RATE_LIMIT_EXCEEDED/);
        });
    });

    it('ignores spoofed X-Forwarded-For unless TRUST_PROXY=true, honors FREE_TIER_MAX_EMAILS="0", and aligns MCP dedup charging', async () => {
        // FREE_TIER_MAX_EMAILS="0" blocks immediately with 429
        await withServer({ isStandby: false, isAtHome: false, env: { FREE_TIER_MAX_EMAILS: '0' } }, async (baseUrl) => {
            const res = await fetch(`${baseUrl}/v1/verify`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ emails: ['a@stripe.com'] }),
            });
            assert.equal(res.status, 429);
        });

        // Spoofed X-Forwarded-For must NOT reset free-tier quota when TRUST_PROXY is false
        const budget = new SharedFreeTierBudget({ maxPerClient: 1, maxGlobal: 10, windowMs: 60_000 });
        await withServer({ isStandby: false, isAtHome: false, freeTierBudget: budget, trustProxy: false }, async (baseUrl) => {
            // MCP verify_emails_batch with duplicate emails charges only 1 (same as REST)
            const m1 = await mcpCall(baseUrl, {
                jsonrpc: '2.0',
                id: 1,
                method: 'tools/call',
                params: { name: 'verify_emails_batch', arguments: { emails: ['dup@stripe.com', 'DUP@stripe.com'] } },
            }, { 'X-Forwarded-For': '1.2.3.4' });
            const m1Json = parseMcpBody(await m1.text(), m1.headers.get('content-type') || '');
            assert.equal(Boolean(m1Json.result.isError), false);

            // Rotating XFF must still hit 429 because TRUST_PROXY is false
            const r2 = await fetch(`${baseUrl}/v1/verify`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '5.6.7.8' },
                body: JSON.stringify({ emails: ['next@stripe.com'] }),
            });
            assert.equal(r2.status, 429);
        });

        // Readiness probe header with "0" reports readiness: false
        await withServer({ isStandby: true, isAtHome: true }, async (baseUrl) => {
            const r = await fetch(`${baseUrl}/health`, { headers: { 'x-apify-container-server-readiness-probe': '0' } });
            const j = await r.json();
            assert.equal(j.readiness, false);
        });

        // Empty FREE_TIER_WINDOW_MS="" must NOT collapse to 1_000 ms (falls back to default 3_600_000 ms)
        const emptyWinBudget = new SharedFreeTierBudget({ maxPerClient: '', windowMs: '' });
        assert.equal(emptyWinBudget.maxPerClient, 100);
        assert.equal(emptyWinBudget.windowMs, 3_600_000);

        // Standby REST returns HTTP 402 and MCP returns isError:true when actor-start hits { chargedCount: 1, eventChargeLimitReached: true }
        const startLimitBilling = new BillingQueue({
            failClosed: true,
            chargeImpl: async () => ({ chargedCount: 1, eventChargeLimitReached: true }),
        });
        await withServer({ isStandby: true, isAtHome: true, billing: startLimitBilling }, async (baseUrl) => {
            const restRes = await fetch(`${baseUrl}/v1/verify`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'x-actor-request-id': 'req-lim-rest' },
                body: JSON.stringify({ emails: ['a@stripe.com'] }),
            });
            assert.equal(restRes.status, 402);

            const mcpRes = await mcpCall(baseUrl, {
                jsonrpc: '2.0',
                id: 1,
                method: 'tools/call',
                params: { name: 'verify_email', arguments: { email: 'a@stripe.com' } },
            }, { 'x-actor-request-id': 'req-lim-mcp' });
            const mcpJson = parseMcpBody(await mcpRes.text(), mcpRes.headers.get('content-type') || '');
            assert.equal(mcpJson.result.isError, true);
            assert.match(mcpJson.result.content[0].text, /CHARGE_LIMIT_REACHED/);
        });
    });
});
