import { describe, expect, it } from "vitest";
import {
  isAllowedWebhookUrl,
  parseWebhookEvents,
  signWebhookPayload,
} from "../src/core/webhook";

describe("webhook signing", () => {
  it("signs `<timestamp>.<body>` with HMAC-SHA256 (known answer)", async () => {
    // Cross-checked against node:crypto:
    //   createHmac("sha256", "test-webhook-secret").update("1700000000." + '{"id":"1"}').digest("hex")
    const body = JSON.stringify({ id: "1" });
    const signature = await signWebhookPayload("test-webhook-secret", 1700000000, body);
    expect(signature).toBe("619dd50700a0829a92735da3a1d9a535dabf0ef4254ebd95aedec456b867b895");
    expect(await signWebhookPayload("other-secret", 1700000000, body)).not.toBe(signature);
    expect(await signWebhookPayload("test-webhook-secret", 1700000001, body)).not.toBe(signature);
  });

  it("parses event lists separated by spaces or commas", () => {
    expect(parseWebhookEvents("user.login, app.created  app.deleted")).toEqual([
      "user.login",
      "app.created",
      "app.deleted",
    ]);
    expect(parseWebhookEvents("")).toEqual([]);
  });
});

describe("webhook URL guard", () => {
  const localIssuer = "http://127.0.0.1:8787";
  const prodIssuer = "https://auth.example.com";

  it("allows public https URLs", () => {
    expect(isAllowedWebhookUrl("https://example.com/hook", prodIssuer)).toBe(true);
    expect(isAllowedWebhookUrl("https://hooks.example.com:8443/edge?x=1", prodIssuer)).toBe(true);
    expect(isAllowedWebhookUrl("https://example.com./hook", prodIssuer)).toBe(true);
  });

  it("rejects plain http, credentials and private hosts for production issuers", () => {
    expect(isAllowedWebhookUrl("http://example.com/hook", prodIssuer)).toBe(false);
    expect(isAllowedWebhookUrl("https://user:pass@example.com/hook", prodIssuer)).toBe(false);
    expect(isAllowedWebhookUrl("https://127.0.0.1/hook", prodIssuer)).toBe(false);
    expect(isAllowedWebhookUrl("https://10.0.0.5/hook", prodIssuer)).toBe(false);
    expect(isAllowedWebhookUrl("https://192.168.1.10/hook", prodIssuer)).toBe(false);
    expect(isAllowedWebhookUrl("https://localhost/hook", prodIssuer)).toBe(false);
    expect(isAllowedWebhookUrl("https://localhost./hook", prodIssuer)).toBe(false);
    expect(isAllowedWebhookUrl("https://foo.localhost/hook", prodIssuer)).toBe(false);
    expect(isAllowedWebhookUrl("https://[::ffff:127.0.0.1]/hook", prodIssuer)).toBe(false);
    expect(isAllowedWebhookUrl("https://[fc00::1]/hook", prodIssuer)).toBe(false);
    expect(isAllowedWebhookUrl("not a url", prodIssuer)).toBe(false);
  });

  it("allows loopback http only for a local http issuer", () => {
    expect(isAllowedWebhookUrl("http://127.0.0.1:9999/hook", localIssuer)).toBe(true);
    expect(isAllowedWebhookUrl("http://localhost:9999/hook", localIssuer)).toBe(true);
    expect(isAllowedWebhookUrl("http://example.com/hook", localIssuer)).toBe(false);
    expect(isAllowedWebhookUrl("http://127.0.0.1:9999/hook", prodIssuer)).toBe(false);
  });
});
