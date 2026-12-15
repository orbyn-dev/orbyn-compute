import { webcrypto, createHash } from "node:crypto";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { bridge } from "../lib/bridge";
import { acceptDashboardCallback, dashboard, leaveDashboard, resetWebHubSessionForTests } from "../lib/webBridge";
import { finishLogin, loginUrl } from "../lib/webLogin";
import { OverviewView } from "../views/OverviewView";
import { makeDaemonStatus } from "./fixtures";
import { DashboardView } from "../views/DashboardView";

const origin = "https://compute-staging.orbyn.dev";
const engine = "https://api-staging.orbyn.dev";
const code = "c".repeat(43);
const token = "ocw_" + "t".repeat(43);
const grant = { access_token: token, expires_in: 900, scope: "compute:read", token_type: "Bearer" };
const queue = { paused: false, max_queued_jobs: 30, active_nodes: 1, used_node_slots: 1, total_node_slots: 3, queued_jobs: 0 };

async function callback() {
  const request = new URL(await loginUrl(origin, sessionStorage));
  return new URL(origin + "/#code=" + code + "&state=" + request.searchParams.get("state"));
}

beforeEach(() => {
  vi.stubGlobal("crypto", webcrypto);
  vi.stubGlobal("fetch", vi.fn());
});

afterEach(() => {
  resetWebHubSessionForTests();
  sessionStorage.clear();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("Compute web sign-in", () => {
  it("uses a one-time S256 proof for the exact origin, scrubs before exchange and never stores access", async () => {
    const request = new URL(await loginUrl(origin, sessionStorage));
    expect(request.origin + request.pathname).toBe("https://account-staging.orbyn.dev/sign-in");
    expect(request.searchParams.get("redirect_uri")).toBe(origin + "/");
    expect(request.searchParams.get("code_challenge_method")).toBe("S256");
    const back = new URL(origin + "/#code=" + code + "&state=" + request.searchParams.get("state"));
    const scrub = vi.fn();
    vi.mocked(fetch).mockImplementationOnce(async (url, init) => {
      expect(scrub).toHaveBeenCalledOnce();
      expect(sessionStorage.length).toBe(0);
      expect(url).toBe(engine + "/v1/oauth/token");
      expect(init).toMatchObject({ method: "POST", redirect: "error", credentials: "omit", cache: "no-store" });
      const body = init?.body as URLSearchParams;
      expect(body.get("code")).toBe(code);
      expect(body.get("redirect_uri")).toBe(origin + "/");
      const verifier = body.get("code_verifier")!;
      expect(request.href).not.toContain(verifier);
      expect(createHash("sha256").update(verifier).digest("base64url")).toBe(request.searchParams.get("code_challenge"));
      return Response.json(grant);
    });
    expect((await finishLogin(back, sessionStorage, scrub))?.token).toBe(token);
    await expect(finishLogin(back, sessionStorage, scrub)).rejects.toThrow();
    expect(fetch).toHaveBeenCalledOnce();
    expect(localStorage.length + sessionStorage.length).toBe(0);
  });

  it("rejects arbitrary origins, missing or mismatched state, extra parameters, cancellation and stale proofs", async () => {
    await expect(loginUrl("https://compute.orbyn.dev.evil.example", sessionStorage)).rejects.toThrow();
    for (const mutate of [
      (url: URL) => { url.host = "compute.orbyn.dev"; },
      (url: URL) => { url.pathname = "/other"; },
      (url: URL) => { url.hash = "code=" + code; },
      (url: URL) => { url.hash += "&code=" + code; },
      (url: URL) => { url.hash = "state=wrong&code=" + code; },
      (url: URL) => { url.hash = url.hash.replace("code=" + code, "error=access_denied"); },
    ]) {
      const url = await callback();
      mutate(url);
      await expect(finishLogin(url, sessionStorage, vi.fn())).rejects.toThrow();
      expect(sessionStorage.length).toBe(0);
    }
    vi.useFakeTimers();
    const stale = await callback();
    vi.advanceTimersByTime(601_000);
    await expect(finishLogin(stale, sessionStorage, vi.fn())).rejects.toThrow();
    expect(fetch).not.toHaveBeenCalled();
  });

  it("refuses unexpected scope or token type", async () => {
    for (const override of [{ scope: "compute:write" }, { token_type: "Other" }, { access_token: "ordinary" }, { expires_in: 901 }]) {
      vi.mocked(fetch).mockResolvedValueOnce(Response.json({ ...grant, ...override }));
      await expect(finishLogin(await callback(), sessionStorage, vi.fn())).rejects.toThrow();
    }
  });

  it("renders only projected fleet data, denies writes, revokes on logout and never restores from storage", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(Response.json(grant)).mockResolvedValueOnce(Response.json(queue))
      .mockResolvedValueOnce(Response.json(queue)).mockResolvedValueOnce(Response.json({ nodes: [{ role: "node", status: "ready" }] }))
      .mockResolvedValueOnce(new Response(""));
    await acceptDashboardCallback(await callback(), sessionStorage, vi.fn());
    expect((await bridge.getDaemonStatus()).webScope).toBe("compute:read");
    await expect(bridge.pauseQueue()).rejects.toThrow(/read-only/);
    render(<DashboardView tab="fleet" />);
    expect(await screen.findByText("Ready")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Budget" })).toBeNull();
    await bridge.signOutAccount(true);
    expect(vi.mocked(fetch).mock.calls.at(-1)?.[0]).toBe(engine + "/v1/oauth/revoke");
    const body = vi.mocked(fetch).mock.calls.at(-1)?.[1]?.body as URLSearchParams;
    expect(body.get("token")).toBe(token);
    expect((await bridge.getDaemonStatus()).auth.logged_in).toBe(false);
    expect(localStorage.length + sessionStorage.length).toBe(0);
  });

  it("shows scoped job progress without native controls and forgets the session on navigation", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(Response.json(grant)).mockResolvedValueOnce(Response.json(queue))
      .mockResolvedValueOnce(Response.json(queue))
      .mockResolvedValueOnce(Response.json({ jobs: [{ job_id: "job-1", kind: "test", state: "running" }] }))
      .mockResolvedValueOnce(Response.json({ shards: [{ shard_index: 0, state: "completed",
        attempt: 1, max_attempts: 2, duration_ms: 153, exit_code: 0, cache_hit: false }] }));
    await acceptDashboardCallback(await callback(), sessionStorage, vi.fn());
    render(<DashboardView tab="jobs" />);
    fireEvent.click(await screen.findByRole("button", { name: "job-1" }));
    expect(await screen.findByText(/153 ms/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Cancel Job|Pause Queue|Run Job/ })).toBeNull();
    leaveDashboard();
    expect((await bridge.getDaemonStatus()).auth.logged_in).toBe(false);
  });

  it("limits the overview to dashboard reads and removes protected data on denial", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(Response.json(grant)).mockResolvedValueOnce(Response.json(queue))
      .mockResolvedValueOnce(Response.json(queue))
      .mockResolvedValueOnce(Response.json({ jobs: [{ job_id: "job_private", kind: "single", state: "running" }] }));
    await acceptDashboardCallback(await callback(), sessionStorage, vi.fn());
    render(<App bridgeApi={bridge} runtimeMode="web" />);
    await screen.findByText("job_private");
    expect(screen.queryByRole("button", { name: /Settings|Run Job|This Machine|Quick jump/ })).toBeNull();
    expect(screen.getByText("Leave dashboard")).toBeInTheDocument();
    expect(screen.getByText("Free slots").parentElement).toHaveTextContent("2");
    vi.mocked(fetch).mockResolvedValueOnce(new Response("", { status: 403 }));
    await act(async () => { await expect(dashboard.queue()).rejects.toThrow(); });
    expect(screen.queryByText("job_private")).toBeNull();
    expect(await screen.findByText(/Dashboard access ended/)).toBeInTheDocument();
  });

  it("handles synchronous expiry before either dashboard read can start", async () => {
    render(<OverviewView daemon={makeDaemonStatus()} api={bridge} delegated web
      navigate={vi.fn()} openJob={vi.fn()} connect={vi.fn()} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Some activity is unavailable");
    expect(fetch).not.toHaveBeenCalled();
  });

  it("clears a denied dashboard even if reading the 403 body fails", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(Response.json(grant)).mockResolvedValueOnce(Response.json(queue));
    await acceptDashboardCallback(await callback(), sessionStorage, vi.fn());
    const denied = new Response("", { status: 403 });
    vi.spyOn(denied, "text").mockRejectedValue(new Error("body lost"));
    vi.mocked(fetch).mockResolvedValueOnce(denied);
    await expect(dashboard.queue()).rejects.toThrow();
    expect((await bridge.getDaemonStatus()).auth.logged_in).toBe(false);
  });

  it("clears a rejected or expired session", async () => {
    vi.useFakeTimers();
    vi.mocked(fetch).mockResolvedValueOnce(Response.json(grant)).mockResolvedValueOnce(Response.json(queue))
      .mockResolvedValueOnce(new Response("", { status: 401 }));
    await acceptDashboardCallback(await callback(), sessionStorage, vi.fn());
    await expect(dashboard.queue()).rejects.toThrow();
    expect((await bridge.getDaemonStatus()).auth.logged_in).toBe(false);
    vi.mocked(fetch).mockResolvedValueOnce(Response.json(grant)).mockResolvedValueOnce(Response.json(queue));
    await acceptDashboardCallback(await callback(), sessionStorage, vi.fn());
    vi.advanceTimersByTime(900_000);
    expect((await bridge.getDaemonStatus()).auth.logged_in).toBe(false);
  });
});
