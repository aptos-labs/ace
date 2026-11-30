/** Retry a new epoch's brief activation gap while a worker observes SERVING. */
export async function postWorkerWithActivationRetry(
    endpoint: string,
    body: string,
    timeoutMs: number,
): Promise<Response> {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    // Leave time for the last request to return its HTTP 404 instead of
    // turning every persistent missing share into an AbortError.
    const retryUntil = Date.now() + Math.max(0, Math.min(timeoutMs, 8000) - 500);
    try {
        // A node acknowledges readiness after installing INIT shares, then
        // observes the on-chain SERVING switch on its next poll. During that
        // short window the handler deliberately hides the preloaded shares.
        for (let attempt = 0; ; attempt++) {
            const resp = await fetch(endpoint, { method: 'POST', body, signal: ctrl.signal });
            const remaining = retryUntil - Date.now();
            if (resp.status !== 404 || remaining <= 0) return resp;
            if (resp.body) await resp.body.cancel().catch(() => undefined);
            const delayMs = Math.min(500 * 2 ** Math.min(attempt, 2), remaining);
            await new Promise<void>((resolve, reject) => {
                const onAbort = () => {
                    clearTimeout(delay);
                    ctrl.signal.removeEventListener('abort', onAbort);
                    reject(ctrl.signal.reason);
                };
                const delay = setTimeout(() => {
                    ctrl.signal.removeEventListener('abort', onAbort);
                    resolve();
                }, delayMs);
                ctrl.signal.addEventListener('abort', onAbort, { once: true });
                if (ctrl.signal.aborted) onAbort();
            });
        }
    } finally {
        clearTimeout(timer);
    }
}
