import { describe, expect, it } from "vitest";
import { parseResourceList, parseUriList } from "../src/core/apps";
import { safeNext } from "../src/core/util";

describe("safeNext", () => {
  it("allows same-origin relative paths with queries", () => {
    expect(safeNext("/authorize?client_id=app_1&state=x")).toBe(
      "/authorize?client_id=app_1&state=x",
    );
    expect(safeNext("/account")).toBe("/account");
  });

  it("rejects external, protocol-relative and control-character targets", () => {
    expect(safeNext("https://evil.example.com")).toBe("/");
    expect(safeNext("//evil.example.com")).toBe("/");
    expect(safeNext("/\\evil.example.com")).toBe("/");
    expect(safeNext("/\r\nSet-Cookie: x=1")).toBe("/");
    expect(safeNext("/..//evil.example.com")).toBe("/");
    expect(safeNext(undefined)).toBe("/");
  });
});

describe("redirect URI validation", () => {
  it("requires https except for loopback development callbacks", () => {
    expect(parseUriList("https://app.example.com/cb")).toEqual(["https://app.example.com/cb"]);
    expect(parseUriList("http://127.0.0.1:8787/cb http://localhost:3000/cb")).toEqual([
      "http://127.0.0.1:8787/cb",
      "http://localhost:3000/cb",
    ]);
    expect(parseUriList("http://app.example.com/cb")).toBeNull();
  });

  it("rejects fragments and embedded credentials", () => {
    expect(parseUriList("https://app.example.com/cb#frag")).toBeNull();
    expect(parseUriList("https://user:pass@app.example.com/cb")).toBeNull();
    expect(parseUriList("javascript:alert(1)")).toBeNull();
  });
});

describe("resource indicator validation", () => {
  it("accepts absolute URIs and rejects fragments/credentials", () => {
    expect(parseResourceList("https://api.example.com")).toEqual(["https://api.example.com"]);
    expect(parseResourceList("https://api.example.com#x")).toBeNull();
    expect(parseResourceList("https://user@api.example.com")).toBeNull();
  });
});
