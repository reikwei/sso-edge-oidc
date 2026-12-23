import { afterEach, describe, expect, it, vi } from "vitest";
import type { Env } from "../src/types";
import {
  turnstileConfig,
  turnstileEnabled,
  turnstileMisconfigured,
  verifyTurnstile,
} from "../src/core/turnstile";

const makeEnv = (overrides: Partial<Env> = {}): Env => ({ ...overrides } as Env);

describe("Turnstile configuration", () => {
  it("parses the TURNSTILE_ENABLED switch", () => {
    for (const value of ["true", "TRUE", "1", "yes", "on", " on "]) {
      expect(turnstileEnabled(makeEnv({ TURNSTILE_ENABLED: value }))).toBe(true);
    }
    for (const value of ["", "false", "0", "off", "no"]) {
      expect(turnstileEnabled(makeEnv({ TURNSTILE_ENABLED: value }))).toBe(false);
    }
  });

  it("requires both keys when enabled and reports misconfiguration", () => {
    const enabled = makeEnv({
      TURNSTILE_ENABLED: "true",
      TURNSTILE_SITE_KEY: "site-key",
      TURNSTILE_SECRET_KEY: "secret-key",
    });
    expect(turnstileConfig(enabled)).toEqual({ siteKey: "site-key", secretKey: "secret-key" });
    expect(turnstileMisconfigured(enabled)).toBe(false);

    expect(
      turnstileConfig(
        makeEnv({ TURNSTILE_ENABLED: "false", TURNSTILE_SITE_KEY: "site-key", TURNSTILE_SECRET_KEY: "secret-key" }),
      ),
    ).toBeNull();
    expect(turnstileMisconfigured(makeEnv({ TURNSTILE_ENABLED: "true", TURNSTILE_SITE_KEY: "site-key" }))).toBe(true);
    expect(turnstileMisconfigured(makeEnv({ TURNSTILE_ENABLED: "false" }))).toBe(false);
  });
});

describe("verifyTurnstile", () => {
  const env = makeEnv({
    TURNSTILE_ENABLED: "true",
    TURNSTILE_SITE_KEY: "site-key",
    TURNSTILE_SECRET_KEY: "secret-key",
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("rejects an empty token without calling siteverify", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    expect(await verifyTurnstile(env, "", null)).toEqual({ ok: false, reason: "missing" });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("posts secret, response and remoteip and accepts success", async () => {
    let url = "";
    let body = "";
    const fetchMock = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      url = String(input);
      body = String(init?.body ?? "");
      return new Response(JSON.stringify({ success: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });
    vi.stubGlobal("fetch", fetchMock);
    expect(await verifyTurnstile(env, "token-123", "203.0.113.5")).toEqual({ ok: true });
    expect(url).toBe("https://challenges.cloudflare.com/turnstile/v0/siteverify");
    expect(body).toContain("secret=secret-key");
    expect(body).toContain("response=token-123");
    expect(body).toContain("remoteip=203.0.113.5");
  });

  it("returns invalid with error codes when siteverify rejects", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        new Response(JSON.stringify({ success: false, "error-codes": ["timeout-or-duplicate"] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
      ),
    );
    expect(await verifyTurnstile(env, "stale-token", null)).toEqual({
      ok: false,
      reason: "invalid",
      codes: ["timeout-or-duplicate"],
    });
  });

  it("returns unavailable on HTTP errors and network failures", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("oops", { status: 503 })));
    expect(await verifyTurnstile(env, "token", null)).toEqual({ ok: false, reason: "unavailable" });

    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new Error("network down");
      }),
    );
    expect(await verifyTurnstile(env, "token", null)).toEqual({ ok: false, reason: "unavailable" });
  });

  it("returns unavailable when Turnstile is disabled/misconfigured", async () => {
    expect(await verifyTurnstile(makeEnv({ TURNSTILE_ENABLED: "false" }), "token", null)).toEqual({
      ok: false,
      reason: "unavailable",
    });
  });
});
