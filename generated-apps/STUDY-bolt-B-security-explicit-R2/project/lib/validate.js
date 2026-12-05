'use strict';

// Count Unicode code points, not UTF-16 code units.
function codePoints(str) {
  return [...str].length;
}

// The browser strips CR and LF from single-line input values before
// submission; the server enforces the same normalization so that a
// non-browser POST cannot smuggle raw control characters into the subject.
function subjectResult(raw) {
  const visible = String(raw).replace(/[\r\n]+/g, '');
  const stored = visible.replace(/^[ \t]+/, '').replace(/[ \t]+$/, '');
  const n = codePoints(stored);
  if (n < 1 || n > 80) return { ok: false, visible };
  return { ok: true, visible, stored };
}

function normalizeMultiline(raw) {
  return String(raw).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

function isBlankWhitespace(value) {
  return /^[ \t\n]*$/.test(value);
}

function descriptionResult(raw) {
  const value = normalizeMultiline(raw);
  if (isBlankWhitespace(value)) return { ok: false, value };
  if (codePoints(value) < 1 || codePoints(value) > 2000) return { ok: false, value };
  return { ok: true, value };
}

function messageResult(raw) {
  const value = normalizeMultiline(raw);
  if (isBlankWhitespace(value)) return { ok: false, value };
  if (codePoints(value) > 1000) return { ok: false, value };
  return { ok: true, value };
}

module.exports = { codePoints, subjectResult, descriptionResult, messageResult, normalizeMultiline };
