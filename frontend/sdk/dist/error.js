/**
 * Raised for every non-2xx API response. `status` is the HTTP status,
 * `code` the server's numeric error code (see cim-slo/src/errors.rs):
 *
 * | code    | status | meaning    |
 * |---------|--------|------------|
 * | 1010001 | 500    | internal   |
 * | 1010002 | 404    | not found  |
 * | 1010003 | 401    | unauthenticated |
 * | 1010004 | 422    | validation |
 * | 1010005 | 403    | forbidden  |
 * | 1010006 | 400    | bad request|
 * | 1010007 | 409    | conflict   |
 * | 1010008 | 429    | rate limit |
 */
export class CimError extends Error {
    status;
    code;
    traceId;
    body;
    constructor(status, body, traceId) {
        const envelope = typeof body === 'object' && body !== null && 'message' in body
            ? body
            : undefined;
        super(envelope?.message ? String(envelope.message) : `cim: HTTP ${status}`);
        this.name = 'CimError';
        this.status = status;
        this.code = envelope?.code ? String(envelope.code) : String(status);
        this.traceId = traceId;
        this.body = body;
    }
}
/** 401 from the management API: token missing, invalid, expired or revoked. */
export function isUnauthorized(error) {
    return error instanceof CimError && error.status === 401;
}
//# sourceMappingURL=error.js.map