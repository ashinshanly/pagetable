import { cpSync, existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = resolve(__dirname, '..');
const outDir = resolve(root, 'dist', 'site');

rmSync(outDir, { recursive: true, force: true });
mkdirSync(resolve(outDir, 'engine', 'core'), { recursive: true });
mkdirSync(resolve(outDir, 'engine', 'security'), { recursive: true });
mkdirSync(resolve(outDir, 'assets'), { recursive: true });

const requiredCompiled = [
  ['dist/src/core/tokenizer.js', 'engine/core/tokenizer.js'],
  ['dist/src/core/types.js', 'engine/core/types.js'],
  ['dist/src/core/digest.js', 'engine/core/digest.js'],
  ['dist/src/security/nx-scanner.js', 'engine/security/nx-scanner.js'],
];

for (const [srcRel, dstRel] of requiredCompiled) {
  const srcPath = resolve(root, srcRel);
  if (!existsSync(srcPath)) {
    throw new Error(`Missing compiled module ${srcRel}. Run "npm run build" first.`);
  }
  cpSync(srcPath, resolve(outDir, dstRel));
}

for (const siteFile of ['index.html', 'styles.css', 'app.js']) {
  const srcFile = resolve(root, 'docs', 'playground', siteFile);
  if (!existsSync(srcFile)) {
    throw new Error(`Missing playground asset docs/playground/${siteFile}`);
  }
  cpSync(srcFile, resolve(outDir, siteFile));
}
for (const asset of ['hero.jpg', 'architecture.png', 'benchmarks.png']) {
  const p = resolve(root, 'docs', 'assets', asset);
  if (existsSync(p)) {
    cpSync(p, resolve(outDir, 'assets', asset));
  }
}

writeFileSync(resolve(outDir, '.nojekyll'), '\n', 'utf8');
console.log(`Built GitHub Pages live playground bundle -> ${outDir}`);
