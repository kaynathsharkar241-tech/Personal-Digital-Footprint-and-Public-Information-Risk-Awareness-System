# Dependency lockfile refresh

The Capacitor packages and local native plugin are declared in `package.json`. The current `package-lock.json` predates those dependencies and must be regenerated on a machine with npm registry access. The build workspace used for this update could not resolve `registry.npmjs.org` (`EAI_AGAIN`), so the lockfile was deliberately left unchanged rather than fabricating dependency versions or integrity hashes. Do not manually invent package versions or integrity hashes.

Use Node.js 26 LTS (or another version satisfying the package engine requirement) and run from the project root:

```bash
node --version
npm --version
npm install --no-audit --no-fund
npm run lockfile:check
npm ci
npm run lint
npm test
npm run build
```

Then commit `package.json` and `package-lock.json` together. The Docker build uses `npm ci`, so it deliberately fails until this lockfile refresh is committed.
