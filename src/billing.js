import crypto from 'node:crypto';
import { Actor, log } from 'apify';
import {
    ACTOR_REQUEST_ID_REGEX,
    DEFAULT_FREE_TIER_GLOBAL_MAX_EMAILS,
    DEFAULT_FREE_TIER_MAX_EMAILS,
    DEFAULT_FREE_TIER_WINDOW_MS,
    PPE_EVENTS,
} from './config.js';
import { RateLimitError, ValidationError } from './errors.js';

/**
 * Extracts and validates the platform-assigned `x-actor-request-id` header.
 *
 * Security invariants:
 * - Reads ONLY `x-actor-request-id` (NEVER client-supplied `x-request-id`).
 * - Rejects arrays, empty values, leading/trailing whitespace, or values outside
 *   `/^[A-Za-z0-9._:-]{1,128}$/`.
 * - In `isAtHome && isStandby`, missing or invalid `x-actor-request-id` throws `ValidationError` (HTTP 400).
 *
 * @param {Record<string, string | string[] | undefined>} headers
 * @param {{ requireHeader?: boolean }} [options]
 * @returns {string | null}
 */
export function extractActorRequestId(headers, options = {}) {
    const requireHeader = Boolean(options.requireHeader);
    const raw = headers?.['x-actor-request-id'];

    if (raw === undefined || raw === null || raw === '') {
        if (requireHeader) {
            throw new ValidationError('Missing required x-actor-request-id header.');
        }
        return null;
    }

    if (typeof raw !== 'string') {
        throw new ValidationError('Invalid x-actor-request-id header: expected a single string value.');
    }

    // Do NOT trim: leading/trailing whitespace must be rejected strictly.
    if (!ACTOR_REQUEST_ID_REGEX.test(raw)) {
        throw new ValidationError(
            'Invalid x-actor-request-id header format (must match /^[A-Za-z0-9._:-]{1,128}$/ with no surrounding whitespace).',
        );
    }

    return raw;
}

/**
 * Generates a unique idempotency key for `Actor.charge` using a full `crypto.randomUUID()` nonce
 * and monotonic sequence index.
 *
 * @param {string} eventName
 * @param {number} idx
 * @param {string | null} [requestId]
 * @returns {string}
 */
export function buildIdempotencyKey(eventName, idx, requestId = null) {
    const nonce = crypto.randomUUID();
    const safeEvent = String(eventName || 'event').replace(/[^A-Za-z0-9._-]/g, '');
    const safeSeq = Math.max(0, Math.floor(Number(idx) || 0));
    if (requestId && ACTOR_REQUEST_ID_REGEX.test(requestId)) {
        return `bev:${requestId}:${safeEvent}:${nonce}:${safeSeq}`;
    }
    return `bev:${safeEvent}:${nonce}:${safeSeq}`;
}

function makeEmptyChargedMap() {
    return {
        [PPE_EVENTS.ACTOR_START]: 0,
        [PPE_EVENTS.EMAIL_VERIFIED]: 0,
    };
}

function parseNonNegIntOrDefault(val, fallback) {
    if (val === undefined || val === null) return fallback;
    if (typeof val === 'string' && val.trim() === '') return fallback;
    const n = Number(val);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(0, Math.floor(n));
}

/**
 * Fail-closed serialized Pay-Per-Event billing queue wrapping `Actor.charge`.
 *
 * Guarantees:
 * - Batch mode (`requestId === null`): all charge calls serialize on a single FIFO tail.
 * - Multi-tenant Standby mode (`requestId !== null`): each `requestId` gets its own FIFO tail,
 *   its own `limitReached` latch, and its own isolated `getStats(requestId)` bucket (zero
 *   head-of-line blocking and zero cross-tenant leakage).
 * - Strict integer `chargedCount`: requires `typeof rawCount === 'number' && Number.isInteger(rawCount) && rawCount >= 0`.
 *   Rejects floats, negative numbers, NaN, Infinity, strings, null, and undefined.
 * - When `failClosed === true` (default when `Actor.isAtHome()` is true):
 *   - Invalid `chargedCount`, thrown errors, OR unflagged zero (`!hitLimit && requested > 0 && rawCount === 0`)
 *     ALL return `chargedCount: 0` with `chargeError` set (never pass through!).
 *   - `{ chargedCount: 1, eventChargeLimitReached: true }` latches the limit AND returns
 *     `chargedCount: 1` so that final paid record is still delivered!
 * - Uses full `crypto.randomUUID()` nonce + sequence index for every `idempotencyKey`.
 *
 * @param {object} [options]
 * @param {(opts: { eventName: string, count: number, idempotencyKey: string, requestId?: string }) => Promise<{ chargedCount?: number, eventChargeLimitReached?: boolean }>} [options.chargeImpl]
 * @param {() => boolean} [options.isAtHomeImpl]
 * @param {boolean} [options.failClosed]
 */
export class BillingQueue {
    constructor(options = {}) {
        this._chargeImpl = options.chargeImpl ?? ((opts) => Actor.charge(opts));
        this._isAtHomeImpl = options.isAtHomeImpl ?? (() => Actor.isAtHome());
        this._explicitFailClosed = typeof options.failClosed === 'boolean' ? options.failClosed : null;

        this._tail = Promise.resolve();
        /** @type {Map<string, Promise<void>>} */
        this._tailsByRequest = new Map();
        this._seq = 0;

        this._limitReached = false;
        this._totalChargedByEvent = makeEmptyChargedMap();
        this._totalChargeCalls = 0;

        /** @type {Map<string, { limitReached: boolean, chargedByEvent: Record<string, number>, totalChargeCalls: number }>} */
        this._stateByRequest = new Map();
    }

    _shouldFailClosed() {
        if (this._explicitFailClosed !== null) {
            return this._explicitFailClosed;
        }
        return Boolean(this._isAtHomeImpl());
    }

    _getOrCreateRequestState(requestId) {
        let state = this._stateByRequest.get(requestId);
        if (!state) {
            if (this._stateByRequest.size >= 10_000) {
                const oldest = this._stateByRequest.keys().next().value;
                if (oldest !== undefined) {
                    this._stateByRequest.delete(oldest);
                    this._tailsByRequest.delete(oldest);
                }
            }
            state = {
                limitReached: false,
                chargedByEvent: makeEmptyChargedMap(),
                totalChargeCalls: 0,
            };
            this._stateByRequest.set(requestId, state);
        }
        return state;
    }

    _latchLimit(requestId) {
        if (requestId) {
            this._getOrCreateRequestState(requestId).limitReached = true;
        } else {
            this._limitReached = true;
        }
    }

    _recordCharge(requestId, eventName, chargedCount) {
        if (requestId) {
            const st = this._getOrCreateRequestState(requestId);
            st.chargedByEvent[eventName] = (st.chargedByEvent[eventName] || 0) + chargedCount;
        } else {
            this._totalChargedByEvent[eventName] = (this._totalChargedByEvent[eventName] || 0) + chargedCount;
        }
    }

    _incrementCallCount(requestId) {
        if (requestId) {
            this._getOrCreateRequestState(requestId).totalChargeCalls++;
        } else {
            this._totalChargeCalls++;
        }
    }

    /**
     * Enqueues a charge call on the serialized queue (global for batch, per-`requestId` for Standby).
     *
     * @param {string} eventName
     * @param {number} [count=1]
     * @param {{ requestId?: string | null }} [opts]
     * @returns {Promise<{
     *   chargedCount: number,
     *   eventChargeLimitReached: boolean,
     *   idempotencyKey: string | null,
     *   chargeError?: string,
     * }>}
     */
    charge(eventName, count = 1, opts = {}) {
        const requestId = opts.requestId ?? null;
        const requested = Math.max(0, Math.floor(Number(count) || 0));
        if (requested === 0) {
            return Promise.resolve({
                chargedCount: 0,
                eventChargeLimitReached: this.isLimitReached(requestId),
                idempotencyKey: null,
            });
        }

        if (requestId) {
            const prev = this._tailsByRequest.get(requestId) ?? Promise.resolve();
            const task = prev.then(() => this._executeCharge(eventName, requested, requestId));
            this._tailsByRequest.set(requestId, task.catch(() => {}));
            return task;
        }

        const task = this._tail.then(() => this._executeCharge(eventName, requested, null));
        this._tail = task.catch(() => {});
        return task;
    }

    async _executeCharge(eventName, requested, requestId) {
        if (this.isLimitReached(requestId)) {
            return {
                chargedCount: 0,
                eventChargeLimitReached: true,
                idempotencyKey: null,
            };
        }

        const idx = this._seq++;
        this._incrementCallCount(requestId);
        const idempotencyKey = buildIdempotencyKey(eventName, idx, requestId);
        const failClosed = this._shouldFailClosed();

        try {
            const chargeArgs = {
                eventName,
                count: requested,
                idempotencyKey,
            };
            if (requestId) {
                chargeArgs.requestId = requestId;
            }
            const result = await this._chargeImpl(chargeArgs);

            const hitLimit = result?.eventChargeLimitReached === true;
            const rawCount = result?.chargedCount;
            const hasValidIntegerCount = typeof rawCount === 'number' && Number.isInteger(rawCount) && rawCount >= 0;

            if (!hasValidIntegerCount) {
                if (failClosed) {
                    const msg = `Invalid PPE charge response for "${eventName}": chargedCount must be a non-negative integer.`;
                    log.error(msg);
                    if (hitLimit) {
                        this._latchLimit(requestId);
                    }
                    return {
                        chargedCount: 0,
                        eventChargeLimitReached: hitLimit,
                        idempotencyKey,
                        chargeError: msg,
                    };
                }

                // Local non-failClosed fallback
                const fallbackCharged = hitLimit ? 0 : requested;
                if (hitLimit) {
                    this._latchLimit(requestId);
                }
                this._recordCharge(requestId, eventName, fallbackCharged);
                return {
                    chargedCount: fallbackCharged,
                    eventChargeLimitReached: hitLimit,
                    idempotencyKey,
                };
            }

            // Fail-closed: unflagged zero (0 charged without eventChargeLimitReached:true) is a billing error.
            if (rawCount === 0 && !hitLimit && requested > 0) {
                if (failClosed) {
                    const msg = `PPE charge returned 0 charged events for "${eventName}" (requested=${requested}) without eventChargeLimitReached.`;
                    log.error(msg);
                    return {
                        chargedCount: 0,
                        eventChargeLimitReached: false,
                        idempotencyKey,
                        chargeError: msg,
                    };
                }
                // Local SDK outside PPE context returns { chargedCount: 0, eventChargeLimitReached: false }.
                this._recordCharge(requestId, eventName, requested);
                return {
                    chargedCount: requested,
                    eventChargeLimitReached: false,
                    idempotencyKey,
                };
            }

            const chargedCount = Math.min(requested, rawCount);

            if (hitLimit) {
                this._latchLimit(requestId);
            }

            this._recordCharge(requestId, eventName, chargedCount);

            return {
                chargedCount,
                eventChargeLimitReached: hitLimit,
                idempotencyKey,
            };
        } catch (err) {
            const msg = err?.message || String(err);
            if (!failClosed) {
                log.debug(`Local PPE charge skipped for "${eventName}": ${msg}`);
                this._recordCharge(requestId, eventName, requested);
                return {
                    chargedCount: requested,
                    eventChargeLimitReached: false,
                    idempotencyKey,
                };
            }

            log.error(`PPE charge failed (fail-closed) for "${eventName}" (count=${requested}): ${msg}`);
            return {
                chargedCount: 0,
                eventChargeLimitReached: false,
                idempotencyKey,
                chargeError: msg,
            };
        }
    }

    /**
     * @param {string | null} [requestId]
     */
    isLimitReached(requestId = null) {
        if (requestId) {
            return Boolean(this._stateByRequest.get(requestId)?.limitReached);
        }
        return this._limitReached;
    }

    /**
     * Returns isolated billing stats. When `requestId` is supplied, returns ONLY that
     * caller's stats (zero cross-tenant leakage).
     *
     * @param {string | null} [requestId]
     */
    getStats(requestId = null) {
        if (requestId) {
            const st = this._stateByRequest.get(requestId);
            return {
                limitReached: Boolean(st?.limitReached),
                chargedByEvent: st ? { ...st.chargedByEvent } : makeEmptyChargedMap(),
                totalChargeCalls: st?.totalChargeCalls ?? 0,
            };
        }
        return {
            limitReached: this._limitReached,
            chargedByEvent: { ...this._totalChargedByEvent },
            totalChargeCalls: this._totalChargeCalls,
        };
    }
}

/**
 * Shared sliding-window free-tier budget applied across BOTH Standby REST and MCP tools
 * when running unauthenticated in standalone mode.
 * Supports explicit `0` for `maxPerClient` / `maxGlobal` to disable free tier completely.
 */
export class SharedFreeTierBudget {
    /**
     * @param {{
     *   maxPerClient?: number,
     *   maxGlobal?: number,
     *   windowMs?: number,
     *   now?: () => number,
     * }} [options]
     */
    constructor(options = {}) {
        this.maxPerClient = parseNonNegIntOrDefault(options.maxPerClient, DEFAULT_FREE_TIER_MAX_EMAILS);
        const rawGlobal = parseNonNegIntOrDefault(options.maxGlobal, DEFAULT_FREE_TIER_GLOBAL_MAX_EMAILS);
        this.maxGlobal = Math.max(this.maxPerClient, rawGlobal);
        this.windowMs = Math.max(1_000, parseNonNegIntOrDefault(options.windowMs, DEFAULT_FREE_TIER_WINDOW_MS));
        this._now = options.now ?? (() => Date.now());

        /** @type {Map<string, { count: number, resetAt: number }>} */
        this._clients = new Map();
        this._global = { count: 0, resetAt: this._now() + this.windowMs };
    }

    _pruneIfExpired(now) {
        if (now >= this._global.resetAt) {
            this._global = { count: 0, resetAt: now + this.windowMs };
            this._clients.clear();
            return;
        }
        if (this._clients.size > 10_000) {
            for (const [k, entry] of this._clients) {
                if (now >= entry.resetAt) {
                    this._clients.delete(k);
                }
            }
        }
    }

    /**
     * Reserves `cost` units (number of emails) from the shared budget for `clientKey`.
     * Throws `RateLimitError` (HTTP 429) if per-client or global quota would be exceeded.
     *
     * @param {string} clientKey
     * @param {number} cost
     */
    consume(clientKey, cost = 1) {
        const units = Math.max(1, Math.floor(Number(cost) || 1));
        const now = this._now();
        this._pruneIfExpired(now);

        const key = String(clientKey || 'anonymous').slice(0, 128);
        let entry = this._clients.get(key);
        if (!entry || now >= entry.resetAt) {
            entry = { count: 0, resetAt: now + this.windowMs };
            this._clients.set(key, entry);
        }

        if (entry.count + units > this.maxPerClient) {
            const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
            throw new RateLimitError(
                `Free-tier rate limit exceeded (${this.maxPerClient} emails per window). Retry in ${retryAfterSec}s or configure SERVER_API_KEY.`,
                { retryAfterSec, remainingClient: Math.max(0, this.maxPerClient - entry.count), scope: 'client' },
            );
        }

        if (this._global.count + units > this.maxGlobal) {
            const retryAfterSec = Math.max(1, Math.ceil((this._global.resetAt - now) / 1000));
            throw new RateLimitError(
                `Global free-tier budget exceeded (${this.maxGlobal} emails per window). Retry in ${retryAfterSec}s.`,
                { retryAfterSec, remainingGlobal: Math.max(0, this.maxGlobal - this._global.count), scope: 'global' },
            );
        }

        entry.count += units;
        this._global.count += units;

        return {
            consumed: units,
            remainingClient: this.maxPerClient - entry.count,
            remainingGlobal: this.maxGlobal - this._global.count,
        };
    }

    getUsage(clientKey = 'anonymous') {
        const now = this._now();
        this._pruneIfExpired(now);
        const entry = this._clients.get(String(clientKey || 'anonymous').slice(0, 128));
        const clientUsed = entry && now < entry.resetAt ? entry.count : 0;
        return {
            clientUsed,
            clientLimit: this.maxPerClient,
            globalUsed: this._global.count,
            globalLimit: this.maxGlobal,
        };
    }
}
