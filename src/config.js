export const SERVICE_NAME = 'bulk-email-verifier-pro';
export const SERVICE_VERSION = '1.0.0';

export const BRAND = Object.freeze({
    name: 'VCorp Labs',
    handle: 'vcorp-dev',
    email: 'agentvcorp@gmail.com',
});

export const PPE_EVENTS = Object.freeze({
    ACTOR_START: 'actor-start',
    EMAIL_VERIFIED: 'email-verified',
});

export const PPE_PRICES_USD = Object.freeze({
    [PPE_EVENTS.ACTOR_START]: 0.0005,
    [PPE_EVENTS.EMAIL_VERIFIED]: 0.0004,
});

export const MAX_BATCH_EMAILS = 10_000;
export const MAX_STANDBY_EMAILS = 100;
export const DEFAULT_CONCURRENCY = 10;
export const MIN_CONCURRENCY = 1;
export const MAX_CONCURRENCY = 20;
export const DEFAULT_TIMEOUT_MS = 4_000;
export const MIN_TIMEOUT_MS = 1_000;
export const MAX_TIMEOUT_MS = 8_000;
export const DEFAULT_PUSH_CHUNK_SIZE = 100;
export const MAX_PUSH_CHUNK_SIZE = 250;
export const MAX_BODY_BYTES = 1 * 1024 * 1024; // 1 MB

export const STATE_STORE_NAME = 'bulk-email-verifier-state';
export const STATE_KEY_REGEX = /^[A-Za-z0-9._-]{1,64}$/;
export const RESERVED_STATE_KEYS = new Set(['RUN_SUMMARY', 'INPUT', 'OUTPUT']);

export const ACTOR_REQUEST_ID_REGEX = /^[A-Za-z0-9._:-]{1,128}$/;

export const DEFAULT_FREE_TIER_MAX_EMAILS = 100;
export const DEFAULT_FREE_TIER_GLOBAL_MAX_EMAILS = 1_000;
export const DEFAULT_FREE_TIER_WINDOW_MS = 60 * 60 * 1000; // 1 hour

/**
 * Resolves the HTTP listen port with Apify's modern precedence order:
 * `ACTOR_WEB_SERVER_PORT` > `ACTOR_STANDBY_PORT` > `PORT` > fallback.
 *
 * @param {NodeJS.ProcessEnv} [env]
 * @param {number} [fallback=3000]
 * @returns {number}
 */
export function resolveServerPort(env = process.env, fallback = 3000) {
    for (const key of ['ACTOR_WEB_SERVER_PORT', 'ACTOR_STANDBY_PORT', 'PORT']) {
        const raw = env?.[key];
        if (raw === undefined || raw === null || String(raw).trim() === '') continue;
        const parsed = Number.parseInt(String(raw).trim(), 10);
        if (Number.isInteger(parsed) && parsed > 0 && parsed <= 65535) {
            return parsed;
        }
    }
    return fallback;
}
