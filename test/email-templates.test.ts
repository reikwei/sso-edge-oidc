import { describe, expect, it } from "vitest";
import { renderOtpEmail } from "../src/core/email-templates";

describe("OTP email template", () => {
  it("renders a branded HTML + plain-text verification email", () => {
    const mail = renderOtpEmail({
      brand: "My <Brand>",
      code: "123456",
      expiresMinutes: 10,
      issuer: "https://auth.example.com",
    });
    expect(mail.subject).toBe("My <Brand> verification code");
    expect(mail.text).toBe(
      "Your My <Brand> verification code is 123456. It expires in 10 minutes. If you did not request this code you can ignore this email.",
    );
    expect(mail.html).toContain("My &lt;Brand&gt;");
    expect(mail.html).toContain("123456");
    expect(mail.html).toContain("https://auth.example.com");
    expect(mail.html).not.toContain("My <Brand>");
  });

  it("renders purpose-specific Chinese copy while keeping the e2e verification-code clause", () => {
    const loginMail = renderOtpEmail({
      brand: "SSO Edge OIDC",
      code: "123456",
      purpose: "login",
    });
    expect(loginMail.subject).toContain("登录验证码");
    expect(loginMail.text).toContain("verification code is 123456");
    expect(loginMail.html).toContain("123456");

    const resetMail = renderOtpEmail({
      brand: "SSO Edge OIDC",
      code: "654321",
      purpose: "reset",
    });
    expect(resetMail.subject).toContain("重置密码验证码");
    expect(resetMail.text).toContain("verification code is 654321");
  });

  it("strips CR/LF from the brand to prevent header injection", () => {
    const mail = renderOtpEmail({ brand: "Evil\r\nBcc: attacker@example.com", code: "654321" });
    expect(mail.subject).not.toMatch(/[\r\n]/);
    expect(mail.text).not.toMatch(/[\r\n]/);
  });
});
