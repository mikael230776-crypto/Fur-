// Sends a F.U.R Registry alert by email (Resend) and/or to a webhook (Slack,
// Discord, ntfy and similar). Each channel is off unless its settings are set:
//   RESEND_API_KEY + ALERT_EMAIL_TO (+ ALERT_EMAIL_FROM once your domain is verified)
//   ALERT_WEBHOOK_URL
// Alerts never contain keys, secrets or personal data: only batch numbers,
// record IDs and what went wrong.

export function alertChannels() {
  return {
    email: Boolean(process.env.RESEND_API_KEY && process.env.ALERT_EMAIL_TO),
    webhook: Boolean(process.env.ALERT_WEBHOOK_URL),
  };
}

export function formatAlert(problems, context = {}) {
  const lines = [
    "F.U.R Registry needs attention.",
    "",
    ...problems.map((problem) => `- ${problem}`),
    "",
    `Time: ${new Date().toISOString()}`,
  ];
  if (context.requestId) lines.push(`Request: ${context.requestId}`);
  return { subject: `F.U.R Registry alert: ${problems.length} problem(s)`, text: lines.join("\n") };
}

export async function sendAlert(problems, context = {}, { fetchImpl = fetch } = {}) {
  if (!problems.length) return { sent: [] };
  const { subject, text } = formatAlert(problems, context);
  const channels = alertChannels();
  const sent = [];
  const failed = [];

  if (channels.email) {
    try {
      const response = await fetchImpl("https://api.resend.com/emails", {
        method: "POST",
        headers: { Authorization: `Bearer ${process.env.RESEND_API_KEY}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          from: process.env.ALERT_EMAIL_FROM || "F.U.R Registry <onboarding@resend.dev>",
          to: String(process.env.ALERT_EMAIL_TO).split(",").map((v) => v.trim()).filter(Boolean),
          subject,
          text,
        }),
      });
      if (!response.ok) throw new Error(`Resend answered ${response.status}`);
      sent.push("email");
    } catch (error) {
      failed.push(`email: ${error.message}`);
    }
  }

  if (channels.webhook) {
    try {
      const response = await fetchImpl(process.env.ALERT_WEBHOOK_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: `${subject}\n${text}`, content: `${subject}\n${text}` }),
      });
      if (!response.ok) throw new Error(`Webhook answered ${response.status}`);
      sent.push("webhook");
    } catch (error) {
      failed.push(`webhook: ${error.message}`);
    }
  }

  if (failed.length) console.error("Registry alert delivery failed:", failed.join("; "));
  return { sent, failed };
}
