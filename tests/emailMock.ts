const deliveredCodes = new Map<string, string>();
const deliveredMessages: Array<{ to: string; subject: string; text: string }> = [];

/** Every email sent while the mock is installed, oldest first. */
export function getDeliveredMessages(): Array<{ to: string; subject: string; text: string }> {
  return deliveredMessages;
}

/**
 * Registers through the two-step email flow (sign-up, then the emailed
 * code) and returns the final 201 response, as the old one-step call did.
 */
export async function registerWithEmailCode(
  apiFetch: (base: string, path: string, opts: { method?: string; body?: unknown }) => Promise<{ status: number; data: any }>,
  baseUrl: string,
  body: Record<string, unknown>
): Promise<{ status: number; data: any }> {
  const start = await apiFetch(baseUrl, '/api/auth/register', { method: 'POST', body });
  if (start.status !== 202) return start;
  return apiFetch(baseUrl, '/api/auth/register/confirm', {
    method: 'POST',
    body: { email: body.email, code: getDeliveredOTP(String(body.email)) },
  });
}

export function installEmailMock(): () => void {
  const originalFetch = globalThis.fetch;
  const originalKey = process.env.RESEND_API_KEY;
  const originalFrom = process.env.MAIL_FROM;

  process.env.RESEND_API_KEY = 'test-only-key';
  process.env.MAIL_FROM = 'test@example.org';

  globalThis.fetch = async (input, init) => {
    const url = typeof input === 'string'
      ? input
      : input instanceof URL
        ? input.toString()
        : input.url;

    if (url === 'https://api.resend.com/emails') {
      const body = JSON.parse(String(init?.body || '{}'));

      const email = Array.isArray(body.to)
        ? String(body.to[0])
        : String(body.to);

      deliveredMessages.push({
        to: email.trim().toLowerCase(),
        subject: String(body.subject || ''),
        text: String(body.text || ''),
      });

      const match = String(body.text || '')
        .match(/\b\d{6}\b/);
      if (match) {
        deliveredCodes.set(
          email.trim().toLowerCase(),
          match[0]
        );
      }

      return new Response(
        JSON.stringify({ id: 'test-email-delivery' }),
        {
          status: 200,
          headers: {
            'Content-Type': 'application/json'
          }
        }
      );
    }

    return originalFetch(input, init);
  };

  return () => {
    globalThis.fetch = originalFetch;
    deliveredCodes.clear();
    deliveredMessages.length = 0;

    if (originalKey === undefined) {
      delete process.env.RESEND_API_KEY;
    } else {
      process.env.RESEND_API_KEY = originalKey;
    }

    if (originalFrom === undefined) {
      delete process.env.MAIL_FROM;
    } else {
      process.env.MAIL_FROM = originalFrom;
    }
  };
}

export function getDeliveredOTP(email: string): string {
  const otp = deliveredCodes.get(
    email.trim().toLowerCase()
  );

  if (!otp) {
    throw new Error('No test OTP delivered');
  }

  return otp;
}
