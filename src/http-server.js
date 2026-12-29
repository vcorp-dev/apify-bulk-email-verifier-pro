#!/usr/bin/env node
import http from 'node:http';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { Actor } from 'apify';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import {
    BRAND,
    MAX_BODY_BYTES,
    MAX_STANDBY_EMAILS,
    SERVICE_NAME,
    SERVICE_VERSION,
    resolveServerPort,
} from './config.js';
import { BillingQueue, SharedFreeTierBudget, extractActorRequestId } from './billing.js';
import {
    AuthError,
    PayloadTooLargeError,
    PaymentRequiredError,
    ValidationError,
    VerifierError,
} from './errors.js';
import { createMcpServer } from './mcp-server.js';
import { normalizeVerificationInput, runVerificationPipeline } from './service.js';
import { validateStateKey } from './state-store.js';

const CORS_HEADERS = Object.freeze({
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Api-Key, X-Actor-Request-Id, Mcp-Session-Id, Mcp-Protocol-Version',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
});

function timingSafeEqualStr(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    const bufA = Buffer.from(a);
    const bufB = Buffer.from(b);
    if (bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
}

function parseRequestUrl(req) {
    const rawPath = req.url || '/';
    try {
        const rawHost = typeof req.headers.host === 'string' && req.headers.host.trim()
            ? req.headers.host.trim()
            : 'localhost';
        return new URL(rawPath, `http://${rawHost}`);
    } catch {
        return new URL(rawPath, 'http://localhost');
    }
}

function extractPresentedKey(req) {
    const auth = req.headers.authorization;
    if (typeof auth === 'string' && auth.toLowerCase().startsWith('bearer ')) {
        const token = auth.slice(7).trim();
        if (token) return token;
    }
    const xApiKey = req.headers['x-api-key'];
    if (typeof xApiKey === 'string' && xApiKey.trim()) {
        return xApiKey.trim();
    }
    return undefined;
}

function getClientKey(req, trustProxy) {
    if (trustProxy) {
        const xff = req.headers['x-forwarded-for'];
        if (typeof xff === 'string' && xff.trim()) {
            return xff.split(',')[0].trim();
        }
    }
    return req.socket?.remoteAddress || 'anonymous';
}

function isReadinessProbeHeader(headers) {
    const val = headers?.['x-apify-container-server-readiness-probe'];
    if (typeof val !== 'string') return false;
    const normalized = val.trim().toLowerCase();
    return normalized !== '' && normalized !== '0' && normalized !== 'false';
}

async function readJsonBody(req) {
    const chunks = [];
    let totalBytes = 0;

    for await (const chunk of req) {
        totalBytes += chunk.length;
        if (totalBytes > MAX_BODY_BYTES) {
            throw new PayloadTooLargeError(`Request body exceeds ${MAX_BODY_BYTES} byte limit.`);
        }
        chunks.push(chunk);
    }

    const raw = Buffer.concat(chunks).toString('utf8').trim();
    if (!raw) return undefined;

    try {
        return JSON.parse(raw);
    } catch {
        throw new ValidationError('Invalid JSON in request body.');
    }
}

function sendJson(res, statusCode, payload) {
    if (res.headersSent) {
        if (!res.writableEnded) res.end();
        return;
    }
    res.writeHead(statusCode, {
        'Content-Type': 'application/json; charset=utf-8',
        ...CORS_HEADERS,
    });
    res.end(JSON.stringify(payload));
}

/**
 * Dual-mode Standby / Standalone HTTP server exposing:
 * - `GET /` & `GET /health` (readiness probe honored ONLY here)
 * - `POST /v1/verify` (JSON REST API, capped at 100 emails)
 * - `POST /mcp` (Stateless Streamable HTTP MCP server)
 *
 * Wave-3 invariants enforced:
 * - `x-actor-request-id` read FIRST (never client `x-request-id`), sanitized strictly, required (400) in `isAtHome()` Standby.
 * - `SERVER_API_KEY` checked PRE-body-parse; empty `SERVER_API_KEY=""` is explicitly rejected (401).
 * - `SharedFreeTierBudget` applied to ALL REST and MCP calls when unauthenticated in standalone mode.
 * - `x-apify-container-server-readiness-probe` honored ONLY on `GET /` and `GET /health`.
 * - `Mcp-Protocol-Version` included in CORS headers; `res.headersSent` guards everywhere.
 *
 * @param {object} [options]
 * @param {boolean} [options.isStandby]
 * @param {boolean} [options.isAtHome]
 * @param {string} [options.serverApiKey]
 * @param {BillingQueue} [options.billing]
 * @param {SharedFreeTierBudget} [options.freeTierBudget]
 * @param {any} [options.dnsResolver]
 * @param {any} [options.smtpProbeImpl]
 * @param {NodeJS.ProcessEnv} [options.env]
 */
export function createHttpServer(options = {}) {
    const env = options.env ?? process.env;
    const isStandby = options.isStandby ?? env.APIFY_META_ORIGIN === 'STANDBY';
    const isAtHome = options.isAtHome ?? Actor.isAtHome();
    const billing = options.billing ?? new BillingQueue({ failClosed: isAtHome });
    const trustProxy = options.trustProxy ?? String(env.TRUST_PROXY || '').toLowerCase() === 'true';
    const freeTierBudget = options.freeTierBudget ?? new SharedFreeTierBudget({
        maxPerClient: env.FREE_TIER_MAX_EMAILS,
        maxGlobal: env.FREE_TIER_GLOBAL_MAX_EMAILS,
        windowMs: env.FREE_TIER_WINDOW_MS,
    });

    const hasServerApiKeyOption = Object.prototype.hasOwnProperty.call(options, 'serverApiKey');
    const hasServerApiKeyEnv = Object.prototype.hasOwnProperty.call(env, 'SERVER_API_KEY');
    const serverApiKeyConfigured = hasServerApiKeyOption
        ? options.serverApiKey !== undefined
        : hasServerApiKeyEnv;
    const rawServerApiKey = hasServerApiKeyOption ? options.serverApiKey : env.SERVER_API_KEY;

    /**
     * Checks authentication and Standby `x-actor-request-id` BEFORE body parsing.
     * Returns `{ authenticated: boolean, requestId: string | null }`.
     */
    function authorizePreBody(req) {
        // Strict `x-actor-request-id` check (never reads client `x-request-id`).
        const requestId = extractActorRequestId(req.headers, {
            requireHeader: Boolean(isStandby && isAtHome),
        });

        let authenticated = false;

        if (!isStandby && serverApiKeyConfigured) {
            // Explicitly reject empty SERVER_API_KEY="" to fail closed.
            if (typeof rawServerApiKey !== 'string' || rawServerApiKey.trim() === '') {
                throw new AuthError('Server API key is configured as empty; refusing access.');
            }
            const presented = extractPresentedKey(req);
            if (!presented || !timingSafeEqualStr(presented, rawServerApiKey)) {
                throw new AuthError('Invalid or missing API key. Pass Authorization: Bearer <SERVER_API_KEY> or X-Api-Key.');
            }
            authenticated = true;
        }

        if (isStandby && billing.isLimitReached(requestId)) {
            throw new PaymentRequiredError(
                'Apify Actor charge limit reached. Increase maxTotalChargeUsd to continue.',
            );
        }

        return { authenticated, requestId };
    }

    return http.createServer(async (req, res) => {
        try {
            const url = parseRequestUrl(req);

            if (req.method === 'OPTIONS') {
                if (!res.headersSent) {
                    res.writeHead(204, CORS_HEADERS);
                }
                res.end();
                return;
            }

            // Readiness probe header is honored ONLY on GET / and GET /health (and ignores '0'/'false').
            const isReadinessProbe = isReadinessProbeHeader(req.headers);
            if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/health')) {
                sendJson(res, 200, {
                    status: 'ok',
                    readiness: isReadinessProbe,
                    service: SERVICE_NAME,
                    version: SERVICE_VERSION,
                    brand: BRAND.name,
                    mode: isStandby ? 'standby' : 'standalone',
                    limits: {
                        maxEmailsPerRequest: MAX_STANDBY_EMAILS,
                    },
                    endpoints: {
                        health: '/health',
                        verify: 'POST /v1/verify',
                        mcp: 'POST /mcp',
                    },
                });
                return;
            }

            if (url.pathname === '/v1/verify') {
                if (req.method !== 'POST') {
                    sendJson(res, 405, {
                        error: {
                            code: 'METHOD_NOT_ALLOWED',
                            status: 405,
                            message: 'Method not allowed. Use POST /v1/verify.',
                        },
                    });
                    return;
                }

                // Pre-body-parse auth + x-actor-request-id check
                const { authenticated, requestId } = authorizePreBody(req);
                const body = await readJsonBody(req);
                if (!body || typeof body !== 'object') {
                    throw new ValidationError('Request body must be a JSON object with an "emails" array.');
                }

                // Explicitly reject batch-only stateKey in Standby mode
                if (body.stateKey !== undefined && body.stateKey !== null && body.stateKey !== '') {
                    validateStateKey(body.stateKey, { isStandby: true });
                }

                const normalized = normalizeVerificationInput(body, { isStandby: true });

                // Enforce SharedFreeTierBudget on unauthenticated standalone REST calls.
                if (!isStandby && !authenticated && normalized.emails.length > 0) {
                    freeTierBudget.consume(getClientKey(req, trustProxy), normalized.emails.length);
                }

                const result = await runVerificationPipeline(body, {
                    billing,
                    isStandby: true,
                    collectRecords: true,
                    chargeActorStart: true,
                    requestId,
                    dnsResolver: options.dnsResolver,
                    smtpProbeImpl: options.smtpProbeImpl,
                });

                if (result.runSummary.budgetLimitReached && result.results.length === 0) {
                    throw new PaymentRequiredError(
                        'Apify Actor charge limit reached before emitting verification records.',
                        { billing: result.runSummary.billing },
                    );
                }

                sendJson(res, 200, {
                    results: result.results,
                    runSummary: result.runSummary,
                });
                return;
            }

            if (url.pathname === '/mcp') {
                if (!res.headersSent) {
                    for (const [k, v] of Object.entries(CORS_HEADERS)) {
                        res.setHeader(k, v);
                    }
                }

                if (req.method !== 'POST') {
                    sendJson(res, 405, {
                        jsonrpc: '2.0',
                        error: {
                            code: -32000,
                            message: 'Method not allowed. Use POST /mcp for stateless Streamable HTTP MCP requests.',
                        },
                        id: null,
                    });
                    return;
                }

                // Pre-body-parse auth + x-actor-request-id check
                const { authenticated, requestId } = authorizePreBody(req);
                const parsedBody = await readJsonBody(req);
                const clientKey = getClientKey(req, trustProxy);

                const mcpServer = createMcpServer({
                    billing,
                    isStandby: true,
                    requestId,
                    dnsResolver: options.dnsResolver,
                    smtpProbeImpl: options.smtpProbeImpl,
                    onBeforeRun: (emailCount) => {
                        if (isStandby && billing.isLimitReached(requestId)) {
                            throw new PaymentRequiredError(
                                'Apify Actor charge limit reached. Increase maxTotalChargeUsd to continue.',
                            );
                        }
                        if (!isStandby && !authenticated && emailCount > 0) {
                            freeTierBudget.consume(clientKey, emailCount);
                        }
                    },
                });

                const transport = new StreamableHTTPServerTransport({
                    sessionIdGenerator: undefined,
                });

                res.on('close', () => {
                    transport.close().catch(() => {});
                    mcpServer.close().catch(() => {});
                });

                await mcpServer.connect(transport);
                await transport.handleRequest(req, res, parsedBody);
                return;
            }

            sendJson(res, 404, {
                error: {
                    code: 'NOT_FOUND',
                    status: 404,
                    message: `Route ${req.method} ${url.pathname} not found.`,
                },
            });
        } catch (err) {
            if (res.headersSent) {
                if (!res.writableEnded) res.end();
                return;
            }
            if (err instanceof VerifierError) {
                sendJson(res, err.statusCode, err.toJSON());
                return;
            }
            sendJson(res, 500, {
                error: {
                    code: 'INTERNAL_ERROR',
                    status: 500,
                    message: err?.message || 'Unexpected server error.',
                },
            });
        }
    });
}

const isDirectRun = process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url;
if (isDirectRun) {
    const port = resolveServerPort(process.env, 3000);
    const host = process.env.HOST || '0.0.0.0';
    const server = createHttpServer();
    server.listen(port, host, () => {
        process.stdout.write(
            `[${SERVICE_NAME}] Listening on http://${host}:${port} (GET /health, POST /v1/verify, POST /mcp)\n`,
        );
    });
}
