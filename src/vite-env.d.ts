/// <reference types="vite/client" />

/** True only when the build was made with VITE_GARRISON_AI=on (or 1 / true).
 *  Replaced at compile time by vite.config.ts; the default is false. */
declare const __GARRISON_AI__: boolean;
