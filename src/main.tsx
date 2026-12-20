import React from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './ui/App';
import { applyStoredTheme } from './ui/theme';
// Fonts are bundled (self-hosted) so the app makes no third-party requests.
import '@fontsource-variable/fraunces/opsz.css';
import '@fontsource/ibm-plex-sans/400.css';
import '@fontsource/ibm-plex-sans/500.css';
import '@fontsource/ibm-plex-sans/600.css';
import '@fontsource/ibm-plex-sans/700.css';
import '@fontsource/ibm-plex-mono/400.css';
import '@fontsource/ibm-plex-mono/500.css';
import '@fontsource/ibm-plex-mono/600.css';
import './ui/styles.css';

// Normally already done by /theme.js in <head>; repeated here so the stored
// theme is applied before React renders even if that file is unavailable.
applyStoredTheme();

createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
