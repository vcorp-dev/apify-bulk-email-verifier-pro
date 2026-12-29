import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { MAX_STANDBY_EMAILS, SERVICE_NAME, SERVICE_VERSION } from './config.js';
import { VerifierError } from './errors.js';
import { normalizeVerificationInput, runVerificationPipeline } from './service.js';

/**
 * Creates a stateless Streamable HTTP MCP server exposing:
 * - `verify_email`: single email 6-layer verification
 * - `verify_emails_batch`: batch verification (capped at 100 emails per call)
 *
 * Security & Billing invariants:
 * - Enforces `onConsumeFreeTier(count)` on BOTH tools when unauthenticated in standalone mode.
 * - Returns `{ isError: true }` on any `BillingError`, `RateLimitError`, `PaymentRequiredError`, or `ValidationError`.
 * - Forwards platform-assigned `requestId` (`x-actor-request-id`) to `BillingQueue`.
 *
 * @param {{
 *   billing: import('./billing.js').BillingQueue,
 *   isStandby?: boolean,
 *   requestId?: string | null,
 *   dnsResolver?: any,
 *   smtpProbeImpl?: any,
 *   onBeforeRun?: (emailCount: number) => void,
 * }} options
 */
export function createMcpServer(options) {
    const server = new McpServer({
        name: SERVICE_NAME,
        version: SERVICE_VERSION,
    });

    server.registerTool(
        'verify_email',
        {
            title: 'Verify Single Email Address',
            description: 'Runs zero-proxy 6-layer verification on a single email address: RFC-5322 syntax + punycode, disposable/free-mail/typo detection, role account detection, live DNS MX/Null-MX + provider fingerprinting, SPF/DMARC/MTA-STS, and optional SSRF-safe SMTP probe.',
            inputSchema: {
                email: z.string().min(1).max(320).describe('Email address to verify (e.g. "alex@stripe.com").'),
                timeoutMs: z.number().int().min(1000).max(8000).optional().describe('Per-query DNS/probe timeout in ms (1000–8000, default: 4000).'),
                checkMtaSts: z.boolean().optional().describe('Also check _mta-sts.<domain> TXT record (default: false).'),
                enableSmtpProbe: z.boolean().optional().describe('Attempt optional SSRF-safe SMTP RCPT TO probe (default: false).'),
            },
        },
        async (args) => {
            try {
                options.onBeforeRun?.(1);

                const result = await runVerificationPipeline(
                    {
                        emails: [args.email],
                        concurrency: 1,
                        timeoutMs: args.timeoutMs,
                        checkMtaSts: args.checkMtaSts,
                        enableSmtpProbe: args.enableSmtpProbe,
                        deduplicate: true,
                    },
                    {
                        billing: options.billing,
                        isStandby: options.isStandby ?? true,
                        collectRecords: true,
                        chargeActorStart: true,
                        requestId: options.requestId ?? null,
                        dnsResolver: options.dnsResolver,
                        smtpProbeImpl: options.smtpProbeImpl,
                    },
                );

                return {
                    content: [
                        {
                            type: 'text',
                            text: JSON.stringify({
                                result: result.results[0] ?? null,
                                runSummary: result.runSummary,
                            }, null, 2),
                        },
                    ],
                };
            } catch (err) {
                const message = err instanceof VerifierError
                    ? `[${err.code}] ${err.message}`
                    : (err?.message || 'Unexpected error executing verify_email.');
                return {
                    isError: true,
                    content: [{ type: 'text', text: message }],
                };
            }
        },
    );

    server.registerTool(
        'verify_emails_batch',
        {
            title: 'Verify Batch of Email Addresses',
            description: `Verifies up to ${MAX_STANDBY_EMAILS} email addresses synchronously with per-domain DNS caching across 6 layers (syntax, disposable/free/typo, role, live MX/Null-MX + provider fingerprint, SPF/DMARC/MTA-STS, optional SSRF-safe SMTP probe).`,
            inputSchema: {
                emails: z.array(z.string()).min(1).max(MAX_STANDBY_EMAILS).describe(`Array of email addresses (1–${MAX_STANDBY_EMAILS}). Blank entries are skipped free.`),
                concurrency: z.number().int().min(1).max(20).optional().describe('Concurrency (1–20, default: 10).'),
                timeoutMs: z.number().int().min(1000).max(8000).optional().describe('Per-query DNS/probe timeout in ms (1000–8000, default: 4000).'),
                checkMtaSts: z.boolean().optional().describe('Also check _mta-sts.<domain> TXT record (default: false).'),
                enableSmtpProbe: z.boolean().optional().describe('Attempt optional SSRF-safe SMTP RCPT TO probe (default: false).'),
                deduplicate: z.boolean().optional().describe('Deduplicate normalized emails (default: true).'),
            },
        },
        async (args) => {
            try {
                // Align free-tier counting with REST POST /v1/verify (deduplicated, non-blank emails).
                const normalized = normalizeVerificationInput(args, { isStandby: true });
                if (normalized.emails.length > 0) {
                    options.onBeforeRun?.(normalized.emails.length);
                }

                const result = await runVerificationPipeline(
                    {
                        emails: args.emails,
                        concurrency: args.concurrency,
                        timeoutMs: args.timeoutMs,
                        checkMtaSts: args.checkMtaSts,
                        enableSmtpProbe: args.enableSmtpProbe,
                        deduplicate: args.deduplicate,
                    },
                    {
                        billing: options.billing,
                        isStandby: options.isStandby ?? true,
                        collectRecords: true,
                        chargeActorStart: true,
                        requestId: options.requestId ?? null,
                        dnsResolver: options.dnsResolver,
                        smtpProbeImpl: options.smtpProbeImpl,
                    },
                );

                return {
                    content: [
                        {
                            type: 'text',
                            text: JSON.stringify({
                                results: result.results,
                                runSummary: result.runSummary,
                            }, null, 2),
                        },
                    ],
                };
            } catch (err) {
                const message = err instanceof VerifierError
                    ? `[${err.code}] ${err.message}`
                    : (err?.message || 'Unexpected error executing verify_emails_batch.');
                return {
                    isError: true,
                    content: [{ type: 'text', text: message }],
                };
            }
        },
    );

    return server;
}
