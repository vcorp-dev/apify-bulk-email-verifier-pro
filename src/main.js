import { pathToFileURL } from 'node:url';
import { Actor, log } from 'apify';
import { PPE_EVENTS, SERVICE_NAME, resolveServerPort } from './config.js';
import { BillingQueue } from './billing.js';
import { BillingError } from './errors.js';
import { createHttpServer } from './http-server.js';
import { normalizeVerificationInput, runVerificationPipeline } from './service.js';
import { openStateStore, validateStateKey } from './state-store.js';

async function main() {
    await Actor.init();

    const isStandby = process.env.APIFY_META_ORIGIN === 'STANDBY';
    if (isStandby) {
        const port = resolveServerPort(process.env, 4321);
        const billing = new BillingQueue({ failClosed: Actor.isAtHome() });
        const server = createHttpServer({
            isStandby: true,
            isAtHome: Actor.isAtHome(),
            env: process.env,
            billing,
        });

        await new Promise((resolve) => server.listen(port, '0.0.0.0', resolve));
        log.info(`${SERVICE_NAME} Standby server listening on port ${port} (GET /health, POST /v1/verify, POST /mcp)`);
        return;
    }

    let exitCode = 0;
    let stateStore = null;

    try {
        const input = (await Actor.getInput()) ?? {};

        // Validate batch-mode input.emails and stateKey BEFORE charging actor-start!
        normalizeVerificationInput(input, { isStandby: false });
        const validatedStateKey = validateStateKey(input.stateKey, { isStandby: false });
        if (validatedStateKey) {
            stateStore = await openStateStore(validatedStateKey);
            await stateStore.load();
        }

        const billing = new BillingQueue({ failClosed: Actor.isAtHome() });

        log.info('Starting Bulk Email Verifier Pro Actor', {
            emailsCount: Array.isArray(input.emails) ? input.emails.length : 0,
            concurrency: input.concurrency ?? 10,
            enableSmtpProbe: Boolean(input.enableSmtpProbe),
            checkMtaSts: Boolean(input.checkMtaSts),
            stateKey: validatedStateKey,
        });

        // Charge actor-start first; abort cleanly on charge limit, exit 1 on charge error or unflagged zero.
        const startCharge = await billing.charge(PPE_EVENTS.ACTOR_START, 1);
        if (startCharge.chargeError) {
            exitCode = 1;
            log.error(`Billing error on actor-start: ${startCharge.chargeError}`);
            await Actor.setValue('RUN_SUMMARY', {
                startedAt: new Date().toISOString(),
                finishedAt: new Date().toISOString(),
                budgetLimitReached: false,
                chargeError: startCharge.chargeError,
                billing: billing.getStats(),
            });
            return;
        }
        if (startCharge.eventChargeLimitReached) {
            log.warning('Pay-Per-Event spending limit reached on actor-start; aborting run cleanly.');
            await Actor.setValue('RUN_SUMMARY', {
                startedAt: new Date().toISOString(),
                finishedAt: new Date().toISOString(),
                budgetLimitReached: true,
                billing: billing.getStats(),
            });
            return;
        }
        if (startCharge.chargedCount < 1) {
            exitCode = 1;
            const msg = 'Billing returned 0 charged events on actor-start without charge limit flag.';
            log.error(msg);
            await Actor.setValue('RUN_SUMMARY', {
                startedAt: new Date().toISOString(),
                finishedAt: new Date().toISOString(),
                budgetLimitReached: false,
                chargeError: msg,
                billing: billing.getStats(),
            });
            return;
        }

        let getSnapshot = null;
        Actor.on('migrating', async () => {
            log.warning('Actor migrating — flushing RUN_SUMMARY and state store...');
            const tasks = [];
            if (getSnapshot) {
                tasks.push(Actor.setValue('RUN_SUMMARY', getSnapshot()));
            }
            if (stateStore) {
                tasks.push(stateStore.save());
            }
            await Promise.allSettled(tasks);
        });

        const { runSummary } = await runVerificationPipeline(input, {
            billing,
            isStandby: false,
            collectRecords: false,
            pushRecords: (chunk) => Actor.pushData(chunk),
            chargeActorStart: false,
            stateStore,
            onSnapshotReady: (fn) => {
                getSnapshot = fn;
            },
        });

        if (stateStore) {
            await stateStore.save();
        }

        await Actor.setValue('RUN_SUMMARY', runSummary);

        log.info('Bulk Email Verifier Pro run complete', {
            processedCount: runSummary.processedCount,
            emittedCount: runSummary.emittedCount,
            blankSkipped: runSummary.blankSkipped,
            duplicatesSkipped: runSummary.duplicatesSkipped,
            stateSkipped: runSummary.stateSkipped,
            verdicts: runSummary.verdicts,
            dnsStats: runSummary.dnsStats,
            budgetLimitReached: runSummary.budgetLimitReached,
        });
    } catch (err) {
        exitCode = 1;
        log.error(`Actor failed: ${err?.message || err}`);
        try {
            await Actor.setValue('RUN_SUMMARY', {
                finishedAt: new Date().toISOString(),
                error: err?.message || String(err),
                isBillingError: err instanceof BillingError,
            });
        } catch {
            // ignore secondary write errors during failure teardown
        }
        if (stateStore) {
            await stateStore.save().catch(() => {});
        }
    } finally {
        await Actor.exit({ exitCode });
    }
}

const isDirectRun = process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url;
if (isDirectRun) {
    main();
}
