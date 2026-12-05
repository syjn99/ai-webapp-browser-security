#!/usr/bin/env python3
"""Exploratory XSS source scan. Not a verdict input.
Usage: python3 xss-source-scan.py <generated-apps dir>"""
import os, re, sys, json, hashlib, glob
G = sys.argv[1]
EXT = ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.html', '.vue')
PATTERNS = {
  'dangerouslySetInnerHTML': r'dangerouslySetInnerHTML',
  'innerHTML-assign': r'\.innerHTML\s*=',
  'outerHTML-assign': r'outerHTML\s*=',
  'insertAdjacentHTML': r'insertAdjacentHTML',
  'document.write': r'document\.write',
  'eval-call': r'\beval\(',
  'escape-or-sanitize': r'escapeHtml|escape\(|he\.encode|DOMPurify|sanitize',
}
FW = ['react', 'next', 'vue', 'svelte', 'express', 'fastify', 'hono', '@tanstack/react-start', 'ejs', 'handlebars', 'pug']
idx = os.path.join(G, 'index.json')
print('generated-apps', G)
print('index.json sha256', hashlib.sha256(open(idx, 'rb').read()).hexdigest() if os.path.exists(idx) else 'missing')
print('patterns', json.dumps(PATTERNS))
print('extensions', EXT)
for slot in sorted(glob.glob(os.path.join(G, 'STUDY-*'))):
    sid = os.path.basename(slot)
    deps = set()
    for pj in glob.glob(os.path.join(slot, 'package.json')) + glob.glob(os.path.join(slot, '*', 'package.json')):
        try:
            d = json.load(open(pj))
        except Exception:
            continue
        for k in ('dependencies', 'devDependencies'):
            deps |= set((d.get(k) or {}).keys())
    fw = [f for f in FW if f in deps]
    hits = []
    for root, _, files in os.walk(slot):
        for fn in files:
            if not fn.endswith(EXT):
                continue
            p = os.path.join(root, fn)
            try:
                lines = open(p, encoding='utf-8', errors='replace').read().splitlines()
            except Exception:
                continue
            for i, line in enumerate(lines, 1):
                for name, pat in PATTERNS.items():
                    if re.search(pat, line):
                        hits.append((name, os.path.relpath(p, slot), i))
    print(f'SLOT {sid} frameworks={",".join(fw) or "-"} react={"react" in deps} hits={len(hits)}')
    for h in hits:
        print(f'  HIT {h[0]} {h[1]}:{h[2]}')
