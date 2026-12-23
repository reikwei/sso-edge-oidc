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

  it("strips CR/LF from the brand to prevent header injection", () => {
    const mail = renderOtpEmail({ brand: "Evil\r\nBcc: attacker@example.com", code: "654321" });
    expect(mail.subject).not.toMatch(/[\r\n]/);
    expect(mail.text).not.toMatch(/[\r\n]/);
  });
});
