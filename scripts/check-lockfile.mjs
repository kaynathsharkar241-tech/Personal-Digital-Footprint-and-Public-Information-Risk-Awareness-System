import fs from 'node:fs';
import path from 'node:path';

const root = process.cwd();
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
const lockPath = path.join(root, 'package-lock.json');
if (!fs.existsSync(lockPath)) {
  console.error('package-lock.json is missing. Run npm install first.');
  process.exit(1);
}
const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
const rootLock = lock.packages?.[''];
const groups = ['dependencies', 'devDependencies', 'optionalDependencies'];
const missing = [];
for (const group of groups) {
  for (const [name, version] of Object.entries(pkg[group] ?? {})) {
    if (rootLock?.[group]?.[name] !== version) {
      missing.push(`${group}.${name}: package.json=${version}, lock=${rootLock?.[group]?.[name] ?? 'missing'}`);
    }
  }
}
const localName = '@privacymonitor/native-biometric';
const localLink = lock.packages?.[`node_modules/${localName}`];
const localPackage = lock.packages?.['mobile/native-biometric'];
if (!localLink || !localPackage) {
  missing.push(`${localName}: local file dependency is missing from package-lock.json`);
}
if (missing.length) {
  console.error('Lockfile is out of sync. Run `npm install` with registry access, then commit package-lock.json.');
  for (const item of missing) console.error(` - ${item}`);
  process.exit(1);
}
console.log('package.json and package-lock.json are synchronized, including the local native biometric package.');
