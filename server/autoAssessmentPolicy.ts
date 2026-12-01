/** Explicit operator opt-in only. A Gemini key alone never permits automatic disclosure. */
export function isAutomaticAssessmentEnabled(env: {
  AUTO_AI_ASSESS?: string;
  GEMINI_API_KEY?: string;
}): boolean {
  const key = env.GEMINI_API_KEY?.trim();
  return env.AUTO_AI_ASSESS?.trim().toLowerCase() === 'true' &&
    Boolean(key && key !== 'MY_GEMINI_API_KEY');
}
