import { Actor, log } from 'apify';
import {
    RESERVED_STATE_KEYS,
    STATE_KEY_REGEX,
    STATE_STORE_NAME,
} from './config.js';
import { ValidationError } from './errors.js';

export const MAX_STORED_EMAILS = 50_000;

/**
 * Validates `stateKey` strictly before charging `actor-start`.
 * Rejects reserved keys (`RUN_SUMMARY`, `INPUT`, `OUTPUT`) case-insensitively
 * and rejects keys outside `/^[A-Za-z0-9._-]{1,64}$/`.
 *
 * Also rejects `stateKey` in Standby mode where persistent batch state is disabled.
 *
 * @param {unknown} rawStateKey
 * @param {{ isStandby?: boolean }} [options]
 * @returns {string | null}
 */
export function validateStateKey(rawStateKey, options = {}) {
    if (rawStateKey === undefined || rawStateKey === null || rawStateKey === '') {
        return null;
    }

    if (options.isStandby) {
        throw new ValidationError(
            'stateKey is only supported in batch mode and is disabled in Standby mode.',
        );
    }

    if (typeof rawStateKey !== 'string') {
        throw new ValidationError('stateKey must be a string.');
    }

    const key = rawStateKey.trim();
    if (!STATE_KEY_REGEX.test(key)) {
        throw new ValidationError(
            'Invalid stateKey format. Must match /^[A-Za-z0-9._-]{1,64}$/.',
        );
    }

    if (RESERVED_STATE_KEYS.has(key.toUpperCase())) {
        throw new ValidationError(
            `Reserved stateKey "${key}" is not allowed (cannot be RUN_SUMMARY, INPUT, or OUTPUT).`,
        );
    }

    return key;
}

/**
 * Opens the persistent named KV store (`bulk-email-verifier-state`) for batch incremental runs.
 * Tracks `dirty` state so `save()` is a no-op when no new emails were added, and warns/exposes
 * `isTruncated()` if the cap of 50,000 stored emails is exceeded.
 *
 * @param {string} stateKey
 * @param {{
 *   openStoreImpl?: (name: string) => Promise<{ getValue: (k: string) => Promise<any>, setValue: (k: string, v: any) => Promise<void> }>,
 *   maxStoredEmails?: number,
 * }} [options]
 */
export async function openStateStore(stateKey, options = {}) {
    const validatedKey = validateStateKey(stateKey, { isStandby: false });
    if (!validatedKey) {
        return null;
    }

    const maxStored = Math.max(1, Math.floor(Number(options.maxStoredEmails) || MAX_STORED_EMAILS));
    const openStoreImpl = options.openStoreImpl ?? ((name) => Actor.openKeyValueStore(name));
    const store = await openStoreImpl(STATE_STORE_NAME);
    const seen = new Set();
    let loaded = false;
    let dirty = false;
    let truncated = false;
    let warnedTruncated = false;
    let mutationVersion = 0;
    let saveChain = Promise.resolve();

    async function load() {
        const record = await store.getValue(validatedKey);
        if (record && Array.isArray(record.seenEmails)) {
            for (const entry of record.seenEmails) {
                if (typeof entry === 'string' && entry) {
                    seen.add(entry.toLowerCase());
                }
            }
        }
        if (record?.truncated === true) {
            truncated = true;
        }
        loaded = true;
        dirty = false;
        mutationVersion = 0;
        log.info(`Loaded incremental state "${validatedKey}" from KV store "${STATE_STORE_NAME}" (${seen.size} seen emails).`);
        return seen;
    }

    function has(canonicalEmail) {
        if (!canonicalEmail) return false;
        return seen.has(canonicalEmail.toLowerCase());
    }

    function mark(canonicalEmail) {
        if (!canonicalEmail) return;
        const lower = canonicalEmail.toLowerCase();
        if (seen.has(lower)) {
            return;
        }
        if (seen.size >= maxStored) {
            if (!truncated) {
                truncated = true;
                dirty = true;
                mutationVersion++;
            }
            if (!warnedTruncated) {
                warnedTruncated = true;
                log.warning(
                    `Incremental state "${validatedKey}" reached cap of ${maxStored} emails; additional emails will not be persisted.`,
                );
            }
            return;
        }
        seen.add(lower);
        dirty = true;
        mutationVersion++;
    }

    function save() {
        const task = saveChain.then(async () => {
            if (!loaded || !dirty) return;
            const savedVersion = mutationVersion;
            const snapshotEmails = Array.from(seen);
            const snapshotTruncated = truncated;
            const payload = {
                stateKey: validatedKey,
                updatedAt: new Date().toISOString(),
                count: snapshotEmails.length,
                truncated: snapshotTruncated,
                seenEmails: snapshotEmails,
            };
            await store.setValue(validatedKey, payload);
            if (mutationVersion === savedVersion) {
                dirty = false;
            }
            log.info(`Saved incremental state "${validatedKey}" to KV store "${STATE_STORE_NAME}" (${snapshotEmails.length} seen emails).`);
        });
        saveChain = task.catch(() => {});
        return task;
    }

    return {
        stateKey: validatedKey,
        storeName: STATE_STORE_NAME,
        load,
        has,
        mark,
        save,
        size: () => seen.size,
        isDirty: () => dirty,
        isTruncated: () => truncated,
    };
}
