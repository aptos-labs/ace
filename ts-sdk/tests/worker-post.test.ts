import { afterEach, expect, it, vi } from "vitest";
import { postWorkerWithActivationRetry } from "../src/_internal/worker-post";

afterEach(() => vi.unstubAllGlobals());

it("retries a temporary missing share during epoch activation", async () => {
    const fetchMock = vi.fn()
        .mockResolvedValueOnce(new Response("", { status: 404 }))
        .mockResolvedValueOnce(new Response("ok", { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);

    const response = await postWorkerWithActivationRetry("https://worker.example", "request", 3000);
    expect(response.status).toBe(200);
    expect(fetchMock).toHaveBeenCalledTimes(2);
});

it("returns non-activation errors without retrying", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response("forbidden", { status: 403 }));
    vi.stubGlobal("fetch", fetchMock);

    const response = await postWorkerWithActivationRetry("https://worker.example", "request", 3000);
    expect(response.status).toBe(403);
    expect(fetchMock).toHaveBeenCalledTimes(1);
});

it("keeps retrying after three seconds while within the request timeout", async () => {
    vi.useFakeTimers();
    try {
        const fetchMock = vi.fn()
            .mockResolvedValueOnce(new Response("", { status: 404 }))
            .mockResolvedValueOnce(new Response("", { status: 404 }))
            .mockResolvedValueOnce(new Response("", { status: 404 }))
            .mockResolvedValueOnce(new Response("", { status: 404 }))
            .mockResolvedValueOnce(new Response("ok", { status: 200 }));
        vi.stubGlobal("fetch", fetchMock);

        const pending = postWorkerWithActivationRetry("https://worker.example", "request", 8000);
        await vi.advanceTimersByTimeAsync(5500);
        expect((await pending).status).toBe(200);
        expect(fetchMock).toHaveBeenCalledTimes(5);
    } finally {
        vi.useRealTimers();
    }
});

it("returns the final 404 for a persistently missing share", async () => {
    vi.useFakeTimers();
    try {
        const fetchMock = vi.fn().mockResolvedValue(new Response("", { status: 404 }));
        vi.stubGlobal("fetch", fetchMock);

        const pending = postWorkerWithActivationRetry("https://worker.example", "request", 2000);
        await vi.advanceTimersByTimeAsync(1500);
        expect((await pending).status).toBe(404);
        expect(fetchMock).toHaveBeenCalledTimes(3);
    } finally {
        vi.useRealTimers();
    }
});
