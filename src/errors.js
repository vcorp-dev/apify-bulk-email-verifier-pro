export class VerifierError extends Error {
    /**
     * @param {string} message
     * @param {{ code?: string, statusCode?: number, details?: Record<string, unknown> }} [options]
     */
    constructor(message, options = {}) {
        super(message);
        this.name = this.constructor.name;
        this.code = options.code || 'VERIFIER_ERROR';
        this.statusCode = options.statusCode || 500;
        this.details = options.details || null;
    }

    toJSON() {
        const payload = {
            error: {
                code: this.code,
                status: this.statusCode,
                message: this.message,
            },
        };
        if (this.details) {
            payload.error.details = this.details;
        }
        return payload;
    }
}

export class ValidationError extends VerifierError {
    constructor(message, details) {
        super(message, { code: 'VALIDATION_ERROR', statusCode: 400, details });
    }
}

export class AuthError extends VerifierError {
    constructor(message, details) {
        super(message, { code: 'UNAUTHORIZED', statusCode: 401, details });
    }
}

export class PaymentRequiredError extends VerifierError {
    constructor(message, details) {
        super(message, { code: 'CHARGE_LIMIT_REACHED', statusCode: 402, details });
    }
}

export class PayloadTooLargeError extends VerifierError {
    constructor(message, details) {
        super(message, { code: 'PAYLOAD_TOO_LARGE', statusCode: 413, details });
    }
}

export class RateLimitError extends VerifierError {
    constructor(message, details) {
        super(message, { code: 'RATE_LIMIT_EXCEEDED', statusCode: 429, details });
    }
}

export class BillingError extends VerifierError {
    constructor(message, details) {
        super(message, { code: 'BILLING_ERROR', statusCode: 503, details });
    }
}

export class SsrfBlockedError extends VerifierError {
    constructor(message, details) {
        super(message, { code: 'SSRF_BLOCKED', statusCode: 403, details });
    }
}
