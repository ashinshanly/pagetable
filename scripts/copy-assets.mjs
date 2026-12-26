import { copyFileSync, mkdirSync, existsSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = resolve(__dirname, '..');
const srcHtml = resolve(root, 'src', 'ui', 'app.html');
const dstHtml = resolve(root, 'dist', 'src', 'ui', 'app.html');

if (existsSync(srcHtml)) {
  mkdirSync(dirname(dstHtml), { recursive: true });
  copyFileSync(srcHtml, dstHtml);
}
