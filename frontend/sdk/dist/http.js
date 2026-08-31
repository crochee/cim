import { CimError } from './error.js';
/**
 * Extract the 32-hex trace id from a W3C `traceparent` response header
 * (`version-traceid-spanid-flags`). Returns null when the header is
 * missing or malformed.
 */
function traceIdFromTraceparent(headers) {
    const traceparent = headers.get('traceparent');
    if (traceparent === null)
        return null;
    const parts = traceparent.split('-');
    if (parts.length !== 4)
        return null;
    const traceId = parts[1];
    return /^[0-9a-f]{32}$/.test(traceId) ? traceId : null;
}
/**
 * Minimal fetch transport: JSON bodies, bearer auth, query-string
 * serialization, `CimError` lifting for every non-2xx response, and a
 * single 401 → refresh → replay cycle.
 */
export class Http {
    baseUrl;
    fetchImpl;
    getAccessToken;
    onUnauthorized;
    constructor(options) {
        // Same-origin default: an empty baseUrl in the browser means "this
        // origin" (dev proxy / server static mount); Node callers must pass
        // an absolute base.
        const fallback = globalThis.location?.origin ?? '';
        this.baseUrl = (options.baseUrl || fallback).replace(/\/+$/, '');
        this.fetchImpl = options.fetch ?? fetch.bind(globalThis);
        this.getAccessToken = options.getAccessToken ?? (async () => undefined);
        this.onUnauthorized = options.onUnauthorized;
    }
    async request(method, path, opts = {}) {
        let retried = false;
        for (;;) {
            const response = await this.fetchOnce(method, path, opts);
            if (response.ok || response.status !== 401) {
                return this.liftResponse(response);
            }
            if (opts.auth && !retried && this.onUnauthorized) {
                retried = true;
                if (await this.onUnauthorized())
                    continue;
            }
            throw await this.liftError(response);
        }
    }
    async fetchOnce(method, path, opts) {
        const url = new URL(this.baseUrl + path);
        for (const [key, value] of Object.entries(opts.query ?? {})) {
            if (value !== undefined)
                url.searchParams.set(key, String(value));
        }
        const headers = {};
        let body;
        if (opts.json !== undefined) {
            headers['Content-Type'] = 'application/json';
            body = JSON.stringify(opts.json);
        }
        else if (opts.form !== undefined) {
            headers['Content-Type'] = 'application/x-www-form-urlencoded';
            body = new URLSearchParams(opts.form).toString();
        }
        if (opts.auth) {
            const token = await this.getAccessToken();
            if (token)
                headers['Authorization'] = `Bearer ${token}`;
        }
        const init = { method, headers };
        if (body !== undefined)
            init.body = body;
        return this.fetchImpl(url, init);
    }
    async liftResponse(response) {
        if (!response.ok)
            throw await this.liftError(response);
        if (response.status === 204)
            return undefined;
        const text = await response.text();
        if (text.length === 0)
            return undefined;
        return JSON.parse(text);
    }
    async liftError(response) {
        let parsed = null;
        try {
            parsed = await response.json();
        }
        catch {
            parsed = null;
        }
        const traceId = typeof response.headers?.get === 'function' ? traceIdFromTraceparent(response.headers) : null;
        return new CimError(response.status, parsed, traceId);
    }
    get(path, query) {
        return this.request('GET', path, { query, auth: true });
    }
    post(path, json, query) {
        return this.request('POST', path, { json, query, auth: true });
    }
    put(path, json) {
        return this.request('PUT', path, { json, auth: true });
    }
    delete(path, json) {
        const opts = { auth: true };
        if (json !== undefined)
            opts.json = json;
        return this.request('DELETE', path, opts);
    }
    /** Unauthenticated form POST (token endpoints). */
    postForm(path, form) {
        return this.request('POST', path, { form });
    }
}
//# sourceMappingURL=http.js.map