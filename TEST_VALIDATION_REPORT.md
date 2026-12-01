# Privacy Monitor V2 — Integrated fixes and validation evidence

## Provenance and tested version

Base: `PrivacyMonitor-V2-Development-Integrated.zip` (98 entries), combined with the nine-file `Aprivacy-monitor-fixes claude.zip` patch. Original Claude evidence reviewed separately from reproduction. This is a **new integration candidate**, not a mirror of the user's current Mac folder.

## Actual checks performed in the current execution environment

| Check | Observed result | Log |
|---|---|---|
| Node dependency-free automated tests | **46 passed, 0 failed**, comprising the existing 28 tests plus **13 new security tests** and **5 production-package security tests** | `validation-evidence/node_final.log` |
| Python YuNet/matcher unit tests | **8 passed, 0 failed** | `validation-evidence/python_final.log` |
| YuNet/SFace smoke comparisons | **8 same-person transformed comparisons above 0.363**, **1 different-public-portrait comparison below 0.363** (cosine 0.14628), and **1 blank/no-face rejection** | `validation-evidence/biometric_smoke.json` |
| TypeScript/TSX syntax parsing | **65 files**, **0 syntax diagnostics** using globally available TypeScript 5.8 | `validation-evidence/typescript_syntax_parse.log` |
| Python source syntax | **Passed** | `validation-evidence/python_syntax.log` |
| Server integration suites | **BLOCKED**, Express and other packages not available locally | `validation-evidence/server_dependency_check.log` |
| npm install / TypeScript semantic analysis / Vite build | **BLOCKED** here: npm cache misses packages and registry DNS unavailable | `validation-evidence/npm_ci_offline.log` |
| Physical mobile/browser testing | **NOT RUN** | Requires actual devices or accessible staging environment |
| Biometric false-match/false-nonmatch rate | **NOT MEASURED** | Requires a representative consented genuine/impostor dataset |
| Real provider OSINT connectivity | **NOT RUN** | Requires configured credentials/network and authorized test accounts |

The source tests use isolated fixtures. No synthetic OSINT findings were inserted into a live application.

**Do not sum historical Mac pass counts, Claude's reports, and reproduced tests as unique cases.** Your earlier full Mac suite and production build passed on a previous version; those results do not certify this new patch.

## Claude fixes integrated

- Registration recovery codes strengthened from 32-bit to 80-bit CSPRNG values, with matching UI placeholder.
- Evidence download filenames sanitized against control characters, path separators and quoted-header injection, preserving an RFC 5987 UTF-8 filename.
- Corrupted CasesView evidence upload/download handler restored.
- Node 22.18+ runtime requirement documented and lockfile metadata aligned.
- `.env.example` email configuration updated to match the Resend implementation.
- Automatic advisory Gemini assessment function included in the scheduler but **disabled by default**; enabled only by explicit `AUTO_AI_ASSESS=true` plus a configured key. The original Claude patch defaulted to on, which is inappropriate without privacy review and per-account consent. **Leave it disabled unless appropriate per-user consent controls are implemented.**
- Corrected misleading photo status language inherited from the Claude patch; it must not imply a research-calibrated threshold or a human approval decision when local SFace has not run.

## Additional reproducible tests

- `tests/claude_security_fixes.test.ts` — 13 tests for 80-bit recovery codes, filename header safety, automatic AI-off policy, AES-GCM encryption and tamper detection, scrypt password verification, and random token hashing. Cryptographic checks use a temporary `PRIVACY_INSTANCE_DIR` and do not touch the real user database or keys.
- `tests/package_security_unit.test.ts` — 5 tests for excluded private paths, safe release composition, symlink avoidance, byte-determinism, and refusing unexpected keys.
- `scripts/biometric-smoke.py` — real model comparisons with a consented photo or the optional public-domain NASA astronaut sample from scikit-image. **This is only a smoke test, not an identity accuracy or liveness certification.** The optional public-domain portrait samples are not bundled in the ZIP; they are provided by scikit-image and Matplotlib at test time. One negative comparison is not a false-accept-rate measurement.
- `scripts/run-all-local-validation.sh` — one-command Mac validation runner that writes each test log and results.tsv, plus optional consented-photo smoke check. It is safe to run in an isolated clone, not against a production database.

## Packaging results

- The production archive was successfully created from the patched source using the source's own `scripts/package-prod.ts`.
- **79 production archive entries, 34.65 MiB**, both ONNX models present; `instance/`, private databases, keys, and tests excluded.
- ZIP CRC/integrity check passed; two independent packaging runs produced byte-identical archives.
- The source handoff ZIP additionally includes test files and evidence (it is not a production release).

## Mandatory next checks before live deployment

1. On a Mac or other machine with dependencies installed, run `npm ci`, `npm test`, `npm run lint`, and `npm run build` on **this exact patched candidate**. Use the included runner to save pass/fail logs.
2. Verify case and encrypted-evidence authorization in a local isolated database; authentication, backup, email, WebAuthn and OSINT server suites could not run in this container.
3. Perform live OSINT provider checks with authorized test identities and real external connectivity; explicitly report skipped/unavailable providers.
4. Evaluate biometric FAR/FRR using a consented representative impostor/genuine dataset, separately validate real-camera liveness and presentation attacks. Do not treat a 0.363 LFW benchmark as local calibration.
5. Test login, passkeys, camera, PWA, evidence downloads and reports on Android Chrome, iPhone Safari and desktop browsers using HTTPS staging.
6. Perform a separate privacy review before enabling third-party AI processing on scanned findings.

## Local Mac execution

After backing up your project and extracting **this source as a separate candidate directory**:

```bash
cd /path/to/extracted/candidate
bash scripts/run-all-local-validation.sh
```

To additionally run the smoke test with your own authorized photo, set `PM_CONSENTED_FACE_IMAGE=/path/to/photo.jpg` before running. Do not upload biometrics to this chat or a shared issue tracker.
