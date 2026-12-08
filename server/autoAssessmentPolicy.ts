/** Explicit operator opt-in only. A Gemini key alone never permits automatic disclosure. */
export function isAutomaticAssessmentEnabled(env: {
  AUTO_AI_ASSESS?: string;
  GEMINI_API_KEY?: string;
  GROQ_API_KEY?: string;
}): boolean {
  const key = env.GEMINI_API_KEY?.trim();
  const hasKey = Boolean(key && key !== 'MY_GEMINI_API_KEY') || Boolean(env.GROQ_API_KEY?.trim());
  return env.AUTO_AI_ASSESS?.trim().toLowerCase() === 'true' && hasKey;
}
