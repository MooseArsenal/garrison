// Applies the saved light/dark choice before the page paints. Loaded from
// <head> as a same-origin file, so the strict Content-Security-Policy
// (script-src 'self', no inline scripts) allows it. Makes no network request.
// The toggle itself lives in src/ui/theme.ts; keep the storage key in step.
(function () {
  'use strict';
  try {
    if (localStorage.getItem('garrison-theme') === 'dark') document.documentElement.setAttribute('data-theme', 'dark');
  } catch (e) { /* storage blocked: stay on the light default */ }
}());
