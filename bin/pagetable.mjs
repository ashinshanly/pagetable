#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const cliEntry = resolve(__dirname, '..', 'dist', 'src', 'cli', 'index.js');

// Suppress Node's ExperimentalWarning for built-in node:sqlite when invoked via bin
if (!process.execArgv.some((a) => a.includes('ExperimentalWarning')) && !process.env.PAGETABLE_INNER) {
  const child = spawn(
    process.execPath,
    ['--no-warnings=ExperimentalWarning', cliEntry, ...process.argv.slice(2)],
    { stdio: 'inherit', env: { ...process.env, PAGETABLE_INNER: '1' } }
  );
  child.on('exit', (code, signal) => {
    if (signal) process.kill(process.pid, signal);
    process.exit(code ?? 0);
  });
} else {
  await import(cliEntry);
}
