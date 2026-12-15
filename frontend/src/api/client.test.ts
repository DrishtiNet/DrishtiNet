/**
 * [INPUT]: depends on api from ./client, vitest
 * [OUTPUT]: tests API authentication, intrusion simulation route selection, and read-only benchmark requests
 * [POS]: unit test suite for API client
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
// Drishti v0.1 — API client unit tests | 11-Jul-2026
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, registerLogout, restoreSession, setTokens } from "./client";

describe("apiClient auth flow (TESTING.md §4)", () => {
  const fetchMock = vi.fn();
  beforeEach(() => {
    vi.stubGlobal("fetch", fetchMock);
    fetchMock.mockReset();
    setTokens({ access_token: "acc", refresh_token: "ref", token_type: "bearer" });
  });
  afterEach(() => vi.unstubAllGlobals());

  it("refreshes once on 401 then retries, no infinite loop", async () => {
    // 1st call → 401, refresh → 200, retry → 200
    fetchMock
      .mockResolvedValueOnce(new Response(null, { status: 401 }))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ access_token: "new", refresh_token: "ref2" }), {
          status: 200,
        }),
      )
      .mockResolvedValueOnce(new Response(JSON.stringify({ total_exposure_usd: 1 }), { status: 200 }));

    const data = await api.dashboard();
    expect(data.total_exposure_usd).toBe(1);
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it("logs out after refresh fails on repeated 401 (no loop)", async () => {
    const onLogout = vi.fn();
    registerLogout(onLogout);
    fetchMock
      .mockResolvedValueOnce(new Response(null, { status: 401 })) // first request
      .mockResolvedValueOnce(new Response(null, { status: 401 })) // refresh fails
      .mockResolvedValueOnce(new Response(null, { status: 401 })); // retry still 401

    await expect(api.dashboard()).rejects.toBeTruthy();
    expect(onLogout).toHaveBeenCalledTimes(1);
    // no runaway: at most first + refresh + one retry
    expect(fetchMock.mock.calls.length).toBeLessThanOrEqual(3);
  });

  it("coalesces concurrent 401s into a single refresh call", async () => {
    let refreshCalls = 0;
    const retried = new Set<string>();
    fetchMock.mockImplementation((path: string) => {
      if (path === "/api/auth/refresh") {
        refreshCalls++;
        return Promise.resolve(
          new Response(JSON.stringify({ access_token: "new", refresh_token: "ref2" }), {
            status: 200,
          }),
        );
      }
      if (!retried.has(path)) {
        retried.add(path);
        return Promise.resolve(new Response(null, { status: 401 }));
      }
      return Promise.resolve(new Response(JSON.stringify({ ok: path }), { status: 200 }));
    });

    const [dashboard, stats] = await Promise.all([api.dashboard(), api.stats()]);
    expect(dashboard).toMatchObject({ ok: "/api/dashboard" });
    expect(stats).toMatchObject({ ok: "/api/stats" });
    expect(refreshCalls).toBe(1);
  });

  it("calls simulateIntrusion and clearIntrusion endpoints correctly", async () => {
    fetchMock
      .mockResolvedValueOnce(new Response(JSON.stringify([{ id: "t1", kind: "arp_spoof" }]), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ cleared: 1 }), { status: 200 }));

    const threats = await api.simulateIntrusion();
    expect(threats).toHaveLength(1);
    expect(fetchMock.mock.calls[0][0]).toBe("/api/live/simulate-intrusion");

    const clearRes = await api.clearIntrusion();
    expect(clearRes).toEqual({ cleared: 1 });
    expect(fetchMock.mock.calls[1][0]).toBe("/api/live/simulate-intrusion");
  });

  it("calls forecastBenchmark with the selected scenario", async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ job_id: null, risk_score: 0.9, rollout_steps: [] }), { status: 200 }),
    );

    const result = await api.forecastBenchmark("ddos");
    expect(result.job_id).toBeNull();
    expect(fetchMock.mock.calls[0][0]).toBe("/api/v1/forecast/benchmark/ddos");
  });

  it("propagates forecast preview errors without substituting a demo", async () => {
    fetchMock.mockRejectedValueOnce(new TypeError("network down"));
    await expect(api.forecastBenchmark("ddos")).rejects.toThrow("network down");

    fetchMock.mockResolvedValueOnce(new Response(null, { status: 500 }));
    await expect(api.forecastBenchmark("portscan")).rejects.toMatchObject({ status: 500 });

    fetchMock.mockResolvedValueOnce(new Response(null, { status: 404 }));
    await expect(api.forecastBenchmark("normal")).rejects.toMatchObject({ status: 404 });

    expect(fetchMock.mock.calls.map((call) => call[0])).toEqual([
      "/api/v1/forecast/benchmark/ddos",
      "/api/v1/forecast/benchmark/portscan",
      "/api/v1/forecast/benchmark/normal",
    ]);
  });

  it("preserves persisted refresh token when /api/auth/refresh omits refresh_token", async () => {
    localStorage.setItem("drishti_refresh", "ref-initial");
    setTokens({ access_token: "", refresh_token: "ref-initial", token_type: "bearer" });
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ access_token: "acc-refreshed", token_type: "bearer" }), {
        status: 200,
      }),
    );

    const restored = await restoreSession();
    expect(restored).toBe(true);
    expect(localStorage.getItem("drishti_refresh")).toBe("ref-initial");
  });

  it("rotates persisted refresh token when /api/auth/refresh returns a new one", async () => {
    setTokens({ access_token: "", refresh_token: "ref-1", token_type: "bearer" });
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          access_token: "acc-2",
          refresh_token: "ref-2",
          token_type: "bearer",
        }),
        { status: 200 },
      ),
    );

    const restored = await restoreSession();
    expect(restored).toBe(true);
    expect(localStorage.getItem("drishti_refresh")).toBe("ref-2");
  });

  it("keeps refresh token on transient 503 failure and clears on 401 rejection", async () => {
    setTokens({ access_token: "", refresh_token: "ref-keep", token_type: "bearer" });
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 503 }));
    expect(await restoreSession()).toBe(false);
    expect(localStorage.getItem("drishti_refresh")).toBe("ref-keep");

    fetchMock.mockResolvedValueOnce(new Response(null, { status: 401 }));
    expect(await restoreSession()).toBe(false);
    expect(localStorage.getItem("drishti_refresh")).toBeNull();
  });
});
