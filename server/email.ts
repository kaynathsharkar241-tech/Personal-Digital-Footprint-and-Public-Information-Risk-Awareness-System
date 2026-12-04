import crypto from 'node:crypto';

export function generateEmailOTP(): string {
  return crypto.randomInt(0, 1000000)
    .toString()
    .padStart(6, '0');
}

export function isEmailConfigured(): boolean {
  return Boolean(
    process.env.RESEND_API_KEY?.trim() &&
    process.env.MAIL_FROM?.trim()
  );
}

async function sendEmail(message: { to: string; subject: string; html: string; text: string }): Promise<void> {
  if (!isEmailConfigured()) {
    throw new Error('Email delivery is not configured.');
  }

  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${process.env.RESEND_API_KEY}`,
      'Content-Type': 'application/json',
    },
    signal: AbortSignal.timeout(15000),
    body: JSON.stringify({
      from: process.env.MAIL_FROM,
      to: [message.to],
      subject: message.subject,
      html: message.html,
      text: message.text,
    }),
  });

  if (!response.ok) {
    throw new Error(`Email delivery failed (HTTP ${response.status}).`);
  }
}

export async function sendVerificationEmail(
  email: string,
  otp: string,
  expiresInMinutes = 5
): Promise<void> {
  await sendEmail({
    to: email,
    subject: 'Privacy Monitor - Verification Code',
    html: `
      <h2>Privacy Monitor</h2>
      <p>Your email verification code is:</p>
      <h1 style="letter-spacing:8px">${otp}</h1>
      <p>This code expires in ${expiresInMinutes} minutes.</p>
      <p>Do not share this code with anyone.</p>
      <p>If you did not request this code, ignore this email.</p>
    `,
    text: `Your Privacy Monitor verification code is ${otp}. It expires in ${expiresInMinutes} minutes.`,
  });
}

// Sent instead of a code when someone signs up with an email that already
// has an account, so the sign-up screen never reveals that it exists.
export async function sendAccountExistsEmail(email: string): Promise<void> {
  await sendEmail({
    to: email,
    subject: 'Privacy Monitor - Sign-up attempt',
    html: `
      <h2>Privacy Monitor</h2>
      <p>Someone tried to create a Privacy Monitor account with this email address,
      but an account already exists for it.</p>
      <p>If this was you, sign in instead, or use a recovery code if you have lost your password.</p>
      <p>If it was not you, you can ignore this email. Your account has not been changed.</p>
    `,
    text: 'Someone tried to create a Privacy Monitor account with this email address, but an account already exists for it. If this was you, sign in instead. If not, ignore this email; your account has not been changed.',
  });
}

export function hashEmailOTP(
  userId: number,
  otp: string,
  secret: string | Buffer
): string {
  return crypto
    .createHmac('sha256', secret)
    .update(`email-otp:${userId}:${otp}`)
    .digest('hex');
}

export function getOTPExpiry(): string {
  return new Date(Date.now() + 5 * 60 * 1000)
    .toISOString()
    .replace(/\.\d{3}Z$/, 'Z');
}
