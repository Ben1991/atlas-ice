#!/usr/bin/env node
// Makes brain/public/globe/shapes.json: the outline of every country, in dots, for
// the "Where they come from" panel. It reads the globe's own lists (0.json to 3.json)
// with the page's own code, so there is no second map to keep.
//   node scripts/gen-outlines.mjs          writes the file
//   node scripts/gen-outlines.mjs --check  says if the file is out of date
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const pub = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'brain', 'public');
const page = fs.readFileSync(path.join(pub, 'index.html'), 'utf8');
const from = page.indexOf('  const grid=f=>{'), to = page.indexOf('  // opened as a plain file', from);
if (from < 0 || to < 0) throw new Error('the grid code is no longer in index.html');
const unpack = new Function('const rad=Math.PI/180;' + page.slice(from, to) + ';return unpack')();
const lists = [0, 1, 2, 3].map(i => unpack(JSON.parse(fs.readFileSync(path.join(pub, 'globe', i + '.json'), 'utf8'))));

const EDGE = 63.4, MOST = 520, FEWEST = 6, NEAR = 14, rad = Math.PI / 180;
// how far apart two points are, in degrees, also across the date line
const gap = (a, b) => Math.hypot(a[0] - b[0], ((a[1] - b[1] + 540) % 360 - 180) * Math.cos(a[0] * rad));
const middle = l => {
  const lo = l[0][1], s = l.reduce((m, p) => [m[0] + p[0], m[1] + (p[1] - lo + 540) % 360 - 180], [0, 0]);
  return [s[0] / l.length, ((lo + s[1] / l.length + 540) % 360) - 180];
};
// the pieces of a country: dots that touch each other
const pieces = (dots, step) => {
  const left = new Set(dots), out = [];
  while (left.size) {
    const q = [left.values().next().value]; left.delete(q[0]);
    for (let h = 0; h < q.length; h++) for (const p of [...left]) if (gap(q[h], p) < step) { left.delete(p); q.push(p); }
    out.push(q);
  }
  return out.sort((a, b) => b.length - a.length);
};

const out = {};
for (const cc of [...new Set(lists.flatMap(w => w.cc))].sort()) {
  // the finest list that does not have too many dots for a small screen
  let pick = null;
  for (const w of lists) {
    const k = w.cc.indexOf(cc), dots = [];
    for (let i = 0; i < w.dots.length; i += 3) if (w.dots[i + 2] === k) dots.push([w.dots[i], w.dots[i + 1]]);
    if (dots.length && (!pick || dots.length <= MOST)) pick = { dots, step: EDGE / w.f };
  }
  // the main land and what lies near it, not the lands overseas
  const ps = pieces(pick.dots, pick.step * 1.9), mid = middle(ps[0]);
  const keep = ps.filter((p, i) => !i || gap(mid, middle(p)) < NEAR).flat();
  const at = [+mid[0].toFixed(1), +mid[1].toFixed(1)];
  if (keep.length < FEWEST) { out[cc] = [...at, 0, 0, 0, '']; continue; } // too small to draw: a point
  const k = Math.cos(mid[0] * rad), xy = keep.map(p => [((p[1] - mid[1] + 540) % 360 - 180) * k, mid[0] - p[0]]);
  const x0 = Math.min(...xy.map(p => p[0])), y0 = Math.min(...xy.map(p => p[1]));
  const w = Math.max(...xy.map(p => p[0])) - x0, h = Math.max(...xy.map(p => p[1])) - y0, s = Math.max(w, h);
  const bytes = Buffer.from(xy.flatMap(p => [Math.round((p[0] - x0) / s * 255), Math.round((p[1] - y0) / s * 255)]));
  out[cc] = [...at, +(w / s).toFixed(3), +(h / s).toFixed(3), +(pick.step / s).toFixed(4), bytes.toString('base64')];
}
const text = JSON.stringify(out) + '\n', file = path.join(pub, 'globe', 'shapes.json');
if (process.argv.includes('--check')) {
  if (!fs.existsSync(file) || fs.readFileSync(file, 'utf8') !== text) { console.error('shapes.json is out of date: run node scripts/gen-outlines.mjs'); process.exit(1); }
  console.log('shapes.json is fresh');
} else { fs.writeFileSync(file, text); console.log(`${Object.keys(out).length} countries, ${text.length} bytes`); }
