import crypto from 'node:crypto';
import net from 'node:net';
import { DEFAULT_TIMEOUT_MS } from './config.js';
import { SsrfBlockedError } from './errors.js';
import { resolveAndAssertSafeMxHost } from './ssrf.js';

const MAX_SMTP_BUFFER_BYTES = 16 * 1024; // 16 KB
const MAX_SMTP_REPLY_LINES = 50;
const SMTP_CONTROL_CHARS = /[\r\n\0]/;

const EGRESS_BLOCK_ERROR_CODES = new Set([
    'ECONNREFUSED',
    'ETIMEDOUT',
    'EHOSTUNREACH',
    'ENETUNREACH',
    'EACCES',
    'EPERM',
]);

/**
 * Sends a single SMTP command and waits for the complete multi-line response.
 * @param {net.Socket} socket
 * @param {() => Promise<{ code: number, lines: string[] }>} readResponse
 * @param {string} command
 */
async function sendSmtpCommand(socket, readResponse, command) {
    socket.write(`${command}\r\n`);
    return readResponse();
}

/**
 * Performs an optional, SSRF-safe SMTP RCPT TO + catch-all probe against the primary MX host.
 *
 * Security & correctness invariants:
 * - Rejects CR/LF/NUL inside `email`, `domain`, `mxHost`, `heloDomain`, and `mailFrom`.
 * - Resolves MX host via cancellable c-ares SSRF guard FIRST, pinning the validated public IP.
 * - Caps receive buffer at 16 KB and multi-line replies at 50 lines.
 * - Tracks `gotBanner`: timeouts before banner report `"blocked_egress"`, post-banner timeouts report `"unknown"`.
 * - Verifies fallback `HELO` response code (4xx/5xx -> `"unknown"`).
 * - Requires `5xx` on the random catch-all probe to report `"deliverable"` (`4xx` -> `"unknown"`).
 * - Only sends `QUIT\r\n` if `socket.writable && !errored && !socket.destroyed`.
 *
 * @param {{
 *   email: string,
 *   domain: string,
 *   mxHost: string,
 *   timeoutMs?: number,
 *   signal?: AbortSignal,
 *   dnsLookup?: (host: string, opts?: any) => Promise<Array<{ address: string, family: number }>>,
 *   createConnection?: (opts: { host: string, port: number, family: number }) => net.Socket,
 *   heloDomain?: string,
 *   mailFrom?: string,
 * }} options
 * @returns {Promise<{ smtpStatus: 'skipped' | 'blocked_egress' | 'deliverable' | 'undeliverable' | 'catch_all' | 'unknown', smtpDetail: string | null }>}
 */
export async function probeSmtpRecipient(options) {
    const {
        email,
        domain,
        mxHost,
        timeoutMs = DEFAULT_TIMEOUT_MS,
        signal,
        dnsLookup,
        createConnection = (opts) => net.createConnection(opts),
        heloDomain = 'verify.bulk-email-verifier.local',
        mailFrom = 'verify@bulk-email-verifier.local',
    } = options;

    if (!mxHost) {
        return { smtpStatus: 'skipped', smtpDetail: 'No MX host available for SMTP probe.' };
    }

    // Reject SMTP command injection (CR/LF/NUL) across all interpolated fields.
    for (const [label, val] of [
        ['email', email],
        ['domain', domain],
        ['mxHost', mxHost],
        ['heloDomain', heloDomain],
        ['mailFrom', mailFrom],
    ]) {
        if (typeof val !== 'string' || !val || SMTP_CONTROL_CHARS.test(val)) {
            return {
                smtpStatus: 'unknown',
                smtpDetail: `SMTP probe rejected unsafe control characters or empty value in ${label}.`,
            };
        }
    }

    // Strict SSRF validation + IP pinning BEFORE opening any socket.
    let pinned;
    try {
        pinned = await resolveAndAssertSafeMxHost(mxHost, { dnsLookup, timeoutMs, signal });
    } catch (err) {
        if (err instanceof SsrfBlockedError) {
            return {
                smtpStatus: 'unknown',
                smtpDetail: `SMTP probe blocked by SSRF guard: ${err.message}`,
            };
        }
        return {
            smtpStatus: 'unknown',
            smtpDetail: `SMTP MX resolution failed: ${err?.message || err}`,
        };
    }

    return new Promise((resolve) => {
        let settled = false;
        let errored = false;
        let gotBanner = false;
        let socket;
        let buffer = '';
        /** @type {Array<{ resolve: (v: any) => void, reject: (e: Error) => void }>} */
        const waiters = [];
        /** @type {string[]} */
        let currentLines = [];

        let onAbort;

        const finish = (result) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            if (signal && onAbort) {
                signal.removeEventListener('abort', onAbort);
            }
            if (socket && !socket.destroyed) {
                if (!errored && socket.writable) {
                    try {
                        socket.write('QUIT\r\n');
                    } catch {
                        // ignore
                    }
                }
                socket.destroy();
            }
            while (waiters.length > 0) {
                waiters.shift().reject(new Error('SMTP session closed'));
            }
            resolve(result);
        };

        const timer = setTimeout(() => {
            if (!gotBanner) {
                finish({
                    smtpStatus: 'blocked_egress',
                    smtpDetail: `TCP port 25 connection/banner timed out after ${timeoutMs}ms (cloud egress likely blocks SMTP port 25).`,
                });
            } else {
                finish({
                    smtpStatus: 'unknown',
                    smtpDetail: `SMTP server timed out after banner (${timeoutMs}ms).`,
                });
            }
        }, timeoutMs);

        if (signal) {
            onAbort = () => {
                finish({
                    smtpStatus: 'unknown',
                    smtpDetail: 'SMTP probe aborted.',
                });
            };
            if (signal.aborted) {
                onAbort();
                return;
            }
            signal.addEventListener('abort', onAbort, { once: true });
        }

        const readResponse = () => new Promise((res, rej) => {
            if (settled) {
                rej(new Error('SMTP session already closed'));
                return;
            }
            waiters.push({ resolve: res, reject: rej });
        });

        try {
            socket = createConnection({
                host: pinned.pinnedAddress,
                port: 25,
                family: pinned.pinnedFamily,
            });
        } catch (err) {
            errored = true;
            finish({
                smtpStatus: EGRESS_BLOCK_ERROR_CODES.has(err?.code) ? 'blocked_egress' : 'unknown',
                smtpDetail: `SMTP connect error (${err?.code || 'ERR'}): ${err?.message || err}`,
            });
            return;
        }

        socket.setEncoding('utf8');

        socket.on('data', (chunk) => {
            if (settled) return;
            buffer += chunk;
            if (Buffer.byteLength(buffer, 'utf8') > MAX_SMTP_BUFFER_BYTES) {
                finish({
                    smtpStatus: 'unknown',
                    smtpDetail: `SMTP response exceeded ${MAX_SMTP_BUFFER_BYTES} byte buffer cap.`,
                });
                return;
            }

            let idx;
            while ((idx = buffer.indexOf('\n')) !== -1) {
                const line = buffer.slice(0, idx).replace(/\r$/, '');
                buffer = buffer.slice(idx + 1);
                currentLines.push(line);

                if (currentLines.length > MAX_SMTP_REPLY_LINES) {
                    finish({
                        smtpStatus: 'unknown',
                        smtpDetail: `SMTP multi-line reply exceeded ${MAX_SMTP_REPLY_LINES} line cap.`,
                    });
                    return;
                }

                // Final line of SMTP reply has space (or end) after 3-digit status code.
                const match = line.match(/^(\d{3})(?:\s|$)/);
                if (match && waiters.length > 0) {
                    const reply = { code: Number(match[1]), lines: currentLines };
                    currentLines = [];
                    waiters.shift().resolve(reply);
                }
            }
        });

        socket.on('error', (err) => {
            errored = true;
            const code = err?.code || '';
            if (EGRESS_BLOCK_ERROR_CODES.has(code)) {
                finish({
                    smtpStatus: 'blocked_egress',
                    smtpDetail: `Outbound port 25 blocked or unreachable (${code}): ${err.message}`,
                });
            } else {
                finish({
                    smtpStatus: 'unknown',
                    smtpDetail: `SMTP socket error (${code || 'ERR'}): ${err?.message || err}`,
                });
            }
        });

        socket.on('close', () => {
            finish({
                smtpStatus: 'unknown',
                smtpDetail: 'SMTP connection closed unexpectedly before completing RCPT TO check.',
            });
        });

        (async () => {
            const banner = await readResponse();
            gotBanner = true;
            if (banner.code < 200 || banner.code >= 300) {
                finish({
                    smtpStatus: 'unknown',
                    smtpDetail: `SMTP banner rejected (${banner.code}): ${banner.lines.join(' ')}`,
                });
                return;
            }

            const ehlo = await sendSmtpCommand(socket, readResponse, `EHLO ${heloDomain}`);
            if (ehlo.code >= 400) {
                const helo = await sendSmtpCommand(socket, readResponse, `HELO ${heloDomain}`);
                if (helo.code >= 400) {
                    finish({
                        smtpStatus: 'unknown',
                        smtpDetail: `EHLO/HELO rejected (${helo.code}): ${helo.lines.join(' ')}`,
                    });
                    return;
                }
            }

            const fromReply = await sendSmtpCommand(socket, readResponse, `MAIL FROM:<${mailFrom}>`);
            if (fromReply.code >= 400) {
                finish({
                    smtpStatus: 'unknown',
                    smtpDetail: `MAIL FROM rejected (${fromReply.code}): ${fromReply.lines.join(' ')}`,
                });
                return;
            }

            const rcptReply = await sendSmtpCommand(socket, readResponse, `RCPT TO:<${email}>`);
            if (rcptReply.code >= 500 && rcptReply.code < 600) {
                finish({
                    smtpStatus: 'undeliverable',
                    smtpDetail: `MX rejected recipient (${rcptReply.code}): ${rcptReply.lines.join(' ')}`,
                });
                return;
            }

            if (rcptReply.code >= 200 && rcptReply.code < 300) {
                // Probe a random non-existent mailbox to detect catch-all servers.
                const randomLocal = `bev-catchall-${crypto.randomBytes(8).toString('hex')}`;
                const probeReply = await sendSmtpCommand(
                    socket,
                    readResponse,
                    `RCPT TO:<${randomLocal}@${domain}>`,
                );
                if (probeReply.code >= 200 && probeReply.code < 300) {
                    finish({
                        smtpStatus: 'catch_all',
                        smtpDetail: `MX accepted both target and random mailbox (${probeReply.code}).`,
                    });
                    return;
                }
                if (probeReply.code >= 500 && probeReply.code < 600) {
                    finish({
                        smtpStatus: 'deliverable',
                        smtpDetail: `MX accepted recipient (${rcptReply.code}) and rejected random probe (${probeReply.code}).`,
                    });
                    return;
                }
                // 4xx or inconclusive code on random probe cannot prove non-catch-all.
                finish({
                    smtpStatus: 'unknown',
                    smtpDetail: `Catch-all probe returned inconclusive response (${probeReply.code}): ${probeReply.lines.join(' ')}`,
                });
                return;
            }

            finish({
                smtpStatus: 'unknown',
                smtpDetail: `Deferred or inconclusive RCPT TO response (${rcptReply.code}): ${rcptReply.lines.join(' ')}`,
            });
        })().catch((err) => {
            if (!settled) {
                finish({
                    smtpStatus: 'unknown',
                    smtpDetail: `SMTP probe error: ${err?.message || err}`,
                });
            }
        });
    });
}
