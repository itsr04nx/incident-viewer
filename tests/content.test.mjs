import assert from 'node:assert';
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
const source = process.argv.includes('--source');
const legacy = readFileSync('static/index.html', 'utf8');
const fragments = ['header', 'main', 'modals'].map((n) => readFileSync(`src/fragments/${n}.html`, 'utf8')).join('');
const extract = (h) => h.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/g, '').replace(/<[^>]+>/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/\s+/g, ' ').trim();
assert.equal(extract(fragments).length, 1264, 'fragment text length changed');
assert.equal(createHash('sha256').update(extract(legacy)).digest('hex'), '0e7fba27069d4e1948c609558d3ab6b068e3973c55fd6685938654cef2cc228f', 'legacy fixture changed');
const ids = (h) => [...h.matchAll(/ id="([^"]+)"/g)].map((m) => m[1]).sort().join(',');
assert.equal(ids(fragments), ids(legacy.replace(/<script[\s\S]*?<\/script>/g, '')), 'DOM ids differ from legacy body');
for (const cls of ['rui-navbar-brand', 'inc-kpis', 'inc-shell', 'inc-modal-backdrop']) assert.ok(fragments.includes(cls), cls);
assert.ok(readFileSync('src/styles.css', 'utf8').includes('.inc-wrap'), 'styles missing');
assert.ok(readFileSync('src/legacy.ts', 'utf8').includes("api('/api/incidents')"), 'API wiring missing');
if (!source) {
  assert.ok(existsSync('dist/index.html'), 'dist missing');
  const assets = readdirSync('dist/assets').join(' ');
  assert.ok(/\.js/.test(assets) && /\.css/.test(assets), 'dist assets missing');
  assert.ok(readFileSync('dist/index.html', 'utf8').includes('Firm Incident Viewer'), 'title missing');
}
console.log('incident-viewer content tests ok', extract(legacy).length);
