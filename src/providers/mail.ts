import type { Env } from "../types";

export interface MailMessage {
  to: string;
  subject: string;
  html: string;
  text: string;
}

/**
 * Pluggable HTTP mail delivery.
 *
 * MAIL_PROVIDER:
 *   - "log"    (default) prints the message to the worker log; used for local dev / e2e
 *   - "resend" POST https://api.resend.com/emails       (needs MAIL_API_KEY, MAIL_FROM)
 *   - "brevo"  POST https://api.brevo.com/v3/smtp/email (needs MAIL_API_KEY, MAIL_FROM)
 *
 * Workers cannot open raw TCP sockets, so SMTP is intentionally not supported;
 * all providers are plain fetch() calls.
 */
export async function sendMail(env: Env, message: MailMessage): Promise<void> {
  const provider = (env.MAIL_PROVIDER || "log").trim().toLowerCase();
  const apiKey = env.MAIL_API_KEY?.trim() ?? "";
  const from = env.MAIL_FROM?.trim() ?? "";

  if (provider === "log") {
    console.log(`[mail:log] to=${message.to} subject="${message.subject}" text="${message.text}"`);
    return;
  }

  if (!apiKey) throw new Error(`MAIL_API_KEY is required when MAIL_PROVIDER=${provider}`);
  if (!from) throw new Error(`MAIL_FROM is required when MAIL_PROVIDER=${provider}`);

  if (provider === "resend") {
    const response = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { authorization: `Bearer ${apiKey}`, "content-type": "application/json" },
      body: JSON.stringify({
        from,
        to: [message.to],
        subject: message.subject,
        html: message.html,
        text: message.text,
      }),
    });
    if (!response.ok) throw new Error(`Resend error ${response.status}: ${await response.text()}`);
    return;
  }

  if (provider === "brevo") {
    const response = await fetch("https://api.brevo.com/v3/smtp/email", {
      method: "POST",
      headers: { "api-key": apiKey, "content-type": "application/json" },
      body: JSON.stringify({
        sender: { email: from },
        to: [{ email: message.to }],
        subject: message.subject,
        htmlContent: message.html,
        textContent: message.text,
      }),
    });
    if (!response.ok) throw new Error(`Brevo error ${response.status}: ${await response.text()}`);
    return;
  }

  throw new Error(`Unsupported MAIL_PROVIDER: ${provider}`);
}
