#!/usr/bin/env node
/**
 * Optional helper: capture docs/preview.png from a locally served site.
 *
 *   npm i -D playwright-core        # or have playwright installed
 *   python -m http.server 8000 -d site &
 *   node scripts/screenshot.mjs http://127.0.0.1:8000/
 *
 * Set CHROMIUM_PATH if playwright-core needs an explicit browser binary.
 */
import { createRequire } from 'node:module';
import { mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright-core');

const here = dirname(fileURLToPath(import.meta.url));
const outPath = resolve(here, '..', 'docs', 'preview.png');
mkdirSync(dirname(outPath), { recursive: true });
const url = process.argv[2] || 'http://127.0.0.1:8000/';

const browser = await chromium.launch({
  executablePath: process.env.CHROMIUM_PATH || undefined,
  headless: true,
  args: ['--no-sandbox'],
});
const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, deviceScaleFactor: 1 });
await page.goto(url, { waitUntil: 'networkidle' });
await page.waitForFunction(() => document.querySelector('#loading')?.classList.contains('is-done'));
await page.waitForTimeout(500);

// Deterministic showcase state: drill into the largest family, then open the Ledger.
await page.evaluate(() => {
  const el = document.querySelector('#sunburst path[data-depth="1"]');
  el?.dispatchEvent(new MouseEvent('click', { bubbles: true }));
});
await page.waitForTimeout(400);
await page.screenshot({ path: outPath });
await browser.close();
console.log(`wrote ${outPath}`);
