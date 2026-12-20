// Light / dark theme (MooseArsenal suite convention).
//
// Light is the default. Dark is opt-in: data-theme="dark" on <html>, remembered
// in localStorage under "garrison-theme". public/theme.js applies the stored
// choice from <head> before first paint (a same-origin file, so the production
// CSP allows it); applyStoredTheme() repeats it from the entry module in case
// that file is missing. Nothing here touches the network.

export type Theme = 'light' | 'dark';
export const THEME_KEY = 'garrison-theme';

export function storedTheme(): Theme {
  try { return localStorage.getItem(THEME_KEY) === 'dark' ? 'dark' : 'light'; } catch { return 'light'; }
}

export function currentTheme(): Theme {
  return document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
}

function apply(t: Theme): void {
  if (t === 'dark') document.documentElement.setAttribute('data-theme', 'dark');
  else document.documentElement.removeAttribute('data-theme');
}

export function applyStoredTheme(): void { apply(storedTheme()); }

const listeners = new Set<() => void>();
export function onThemeChange(fn: () => void): () => void { listeners.add(fn); return () => { listeners.delete(fn); }; }

export function setTheme(t: Theme): void {
  try { localStorage.setItem(THEME_KEY, t); } catch { /* storage blocked: lasts for this page only */ }
  apply(t);
  listeners.forEach((fn) => fn());
}

export function toggleTheme(): Theme {
  const next: Theme = currentTheme() === 'dark' ? 'light' : 'dark';
  setTheme(next);
  return next;
}
