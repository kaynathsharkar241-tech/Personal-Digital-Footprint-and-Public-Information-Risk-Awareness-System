# Identity Manager and Public Image Discovery — Integration Notes

## Included
- Account-scoped Identity Manager for full names, email addresses, usernames, phone numbers, domains, social-profile URLs and other identifiers.
- Server-side validation, normalized duplicate detection and explicit authorization recording.
- Authorized identity identifiers are merged into existing OSINT scan terms. The existing monitor authorization and email/biometric gates remain in force.
- Google Programmable Search Images integration (`searchType=image`) using saved, selected identifiers only.
- Image discovery requires a verified email, successful local biometric enrollment, explicit per-search consent and an account-level rate limit (3/hour).
- Search result and run history is stored per account.
- No reverse-image facial recognition is claimed or implemented by this integration.
- No reviewer UI, reviewer account, reviewer API, or human-review approval queue.

## Google provider setup
Set `GOOGLE_API_KEY` and `GOOGLE_CSE_ID` in the server `.env`. The Google Programmable Search Engine must be configured to return image results. If either value is missing or Google is unavailable, the endpoint reports the provider as unavailable/error; no synthetic results are generated.

## Privacy and safety
Only identifiers the user owns or is explicitly authorized to monitor may be saved/searched. Every search requires a separate explicit authorization flag. Queries are sent to Google. The app stores returned image URLs and source-page URLs; it does not download or copy third-party images into the photo vault. Results are leads for the account owner to verify, not proof of identity or misuse.

## Test coverage
`tests/identity_manager.test.ts` covers identifier validation, normalization, domain/profile validation, bounded query construction and query escaping. Run it with the existing `npm test` script.
