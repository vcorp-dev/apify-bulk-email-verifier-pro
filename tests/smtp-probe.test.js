import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { probeSmtpRecipient } from '../src/smtp-probe.js';

function makeFakeSmtpSocket(responses) {
    const socket = new EventEmitter();
    socket.destroyed = false;
    socket.commands = [];
    socket.setEncoding = () => {};
    socket.destroy = () => {
        socket.destroyed = true;
    };
    let step = 0;

    // Emit initial greeting banner asynchronously
    queueMicrotask(() => {
        if (!socket.destroyed && responses[step]) {
            socket.emit('data', `${responses[step++]}\r\n`);
        }
    });

    socket.write = (data) => {
        const cmd = String(data).trim();
        socket.commands.push(cmd);
        if (cmd.startsWith('QUIT')) return;
        queueMicrotask(() => {
            if (!socket.destroyed && responses[step]) {
                socket.emit('data', `${responses[step++]}\r\n`);
            }
        });
    };
    return socket;
}

describe('Layer 6: Optional SSRF-safe SMTP probe', () => {
    it('blocks SSRF MX IP before creating any TCP socket', async () => {
        let connected = false;
        const res = await probeSmtpRecipient({
            email: 'a@evil.example',
            domain: 'evil.example',
            mxHost: 'mx.evil.example',
            dnsLookup: async () => [{ address: '10.0.0.5', family: 4 }],
            createConnection: () => {
                connected = true;
                throw new Error('should never connect');
            },
        });
        assert.equal(connected, false);
        assert.equal(res.smtpStatus, 'unknown');
        assert.match(res.smtpDetail, /SSRF guard/i);
    });

    it('reports blocked_egress honestly when port 25 returns ECONNREFUSED', async () => {
        const res = await probeSmtpRecipient({
            email: 'a@stripe.com',
            domain: 'stripe.com',
            mxHost: 'aspmx.l.google.com',
            dnsLookup: async () => [{ address: '142.250.105.26', family: 4 }],
            createConnection: () => {
                const sock = new EventEmitter();
                sock.destroyed = false;
                sock.setEncoding = () => {};
                sock.destroy = () => { sock.destroyed = true; };
                queueMicrotask(() => {
                    const err = new Error('connect ECONNREFUSED');
                    err.code = 'ECONNREFUSED';
                    sock.emit('error', err);
                });
                return sock;
            },
        });
        assert.equal(res.smtpStatus, 'blocked_egress');
    });

    it('distinguishes deliverable, catch_all, and undeliverable responses', async () => {
        const publicDns = async () => [{ address: '142.250.105.26', family: 4 }];

        const deliverable = await probeSmtpRecipient({
            email: 'alice@stripe.com',
            domain: 'stripe.com',
            mxHost: 'aspmx.l.google.com',
            dnsLookup: publicDns,
            createConnection: () => makeFakeSmtpSocket([
                '220 mx.example ESMTP',
                '250-mx.example\r\n250 OK',
                '250 OK',
                '250 2.1.5 OK',
                '550 5.1.1 No such user',
            ]),
        });
        assert.equal(deliverable.smtpStatus, 'deliverable');

        const catchAll = await probeSmtpRecipient({
            email: 'alice@stripe.com',
            domain: 'stripe.com',
            mxHost: 'aspmx.l.google.com',
            dnsLookup: publicDns,
            createConnection: () => makeFakeSmtpSocket([
                '220 mx.example ESMTP',
                '250 OK',
                '250 OK',
                '250 2.1.5 OK',
                '250 2.1.5 Catch-all accepted',
            ]),
        });
        assert.equal(catchAll.smtpStatus, 'catch_all');

        const undeliverable = await probeSmtpRecipient({
            email: 'nobody@stripe.com',
            domain: 'stripe.com',
            mxHost: 'aspmx.l.google.com',
            dnsLookup: publicDns,
            createConnection: () => makeFakeSmtpSocket([
                '220 mx.example ESMTP',
                '250 OK',
                '250 OK',
                '550 5.1.1 User unknown',
            ]),
        });
        assert.equal(undeliverable.smtpStatus, 'undeliverable');
    });

    it('rejects CRLF injection, enforces 16KB buffer cap, checks HELO failure, requires 5xx for deliverable, and handles post-banner timeout as unknown', async () => {
        const publicDns = async () => [{ address: '142.250.105.26', family: 4 }];

        // CRLF injection rejected before socket connect
        let connected = false;
        const crlf = await probeSmtpRecipient({
            email: 'a@stripe.com\r\nDATA',
            domain: 'stripe.com',
            mxHost: 'aspmx.l.google.com',
            dnsLookup: publicDns,
            createConnection: () => { connected = true; throw new Error('must not connect'); },
        });
        assert.equal(connected, false);
        assert.equal(crlf.smtpStatus, 'unknown');

        // 4xx on random catch-all probe -> unknown (NOT deliverable)
        const fourXx = await probeSmtpRecipient({
            email: 'alice@stripe.com',
            domain: 'stripe.com',
            mxHost: 'aspmx.l.google.com',
            dnsLookup: publicDns,
            createConnection: () => makeFakeSmtpSocket([
                '220 mx.example ESMTP',
                '250 OK',
                '250 OK',
                '250 2.1.5 OK',
                '450 4.2.1 Try again later',
            ]),
        });
        assert.equal(fourXx.smtpStatus, 'unknown');

        // Fallback HELO failure -> unknown
        const heloFail = await probeSmtpRecipient({
            email: 'alice@stripe.com',
            domain: 'stripe.com',
            mxHost: 'aspmx.l.google.com',
            dnsLookup: publicDns,
            createConnection: () => makeFakeSmtpSocket([
                '220 mx.example ESMTP',
                '500 EHLO unsupported',
                '501 HELO rejected',
            ]),
        });
        assert.equal(heloFail.smtpStatus, 'unknown');

        // Oversized >16KB buffer -> unknown
        const huge = await probeSmtpRecipient({
            email: 'alice@stripe.com',
            domain: 'stripe.com',
            mxHost: 'aspmx.l.google.com',
            dnsLookup: publicDns,
            createConnection: () => {
                const sock = new EventEmitter();
                sock.destroyed = false;
                sock.writable = true;
                sock.setEncoding = () => {};
                sock.write = () => {};
                sock.destroy = () => { sock.destroyed = true; };
                queueMicrotask(() => sock.emit('data', '220 ' + 'A'.repeat(17 * 1024)));
                return sock;
            },
        });
        assert.equal(huge.smtpStatus, 'unknown');

        // Post-banner timeout -> unknown (not blocked_egress)
        const postBannerTimeout = await probeSmtpRecipient({
            email: 'alice@stripe.com',
            domain: 'stripe.com',
            mxHost: 'aspmx.l.google.com',
            timeoutMs: 80,
            dnsLookup: publicDns,
            createConnection: () => {
                const sock = new EventEmitter();
                sock.destroyed = false;
                sock.writable = true;
                sock.setEncoding = () => {};
                sock.write = () => {};
                sock.destroy = () => { sock.destroyed = true; };
                queueMicrotask(() => sock.emit('data', '220 mx.example ESMTP\r\n'));
                return sock;
            },
        });
        assert.equal(postBannerTimeout.smtpStatus, 'unknown');

        // Errored socket must not receive QUIT
        let quitSent = false;
        const errSock = await probeSmtpRecipient({
            email: 'alice@stripe.com',
            domain: 'stripe.com',
            mxHost: 'aspmx.l.google.com',
            dnsLookup: publicDns,
            createConnection: () => {
                const sock = new EventEmitter();
                sock.destroyed = false;
                sock.writable = true;
                sock.setEncoding = () => {};
                sock.write = (d) => { if (String(d).includes('QUIT')) quitSent = true; };
                sock.destroy = () => { sock.destroyed = true; };
                queueMicrotask(() => {
                    const err = new Error('connect ECONNREFUSED');
                    err.code = 'ECONNREFUSED';
                    sock.emit('error', err);
                });
                return sock;
            },
        });
        assert.equal(errSock.smtpStatus, 'blocked_egress');
        assert.equal(quitSent, false);
    });
});
