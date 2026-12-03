/** @type {import('tailwindcss').Config} */
// sec17.F: every colour is a theme token (RGB channels in CSS variables, see
// src/index.css) so the console switches light/dark without `dark:` variants.
const token = (name) => `rgb(var(--${name}) / <alpha-value>)`;

export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  darkMode: ['selector', '[data-theme="dark"]'],
  theme: {
    extend: {
      colors: {
        // Console surfaces.
        canvas: token('canvas'),
        surface: token('surface'),
        raised: token('raised'),
        line: token('line'),
        ink: token('ink'),
        muted: token('muted'),
        // Dark navigation chrome (sidebar + top bar) in both themes.
        chrome: { DEFAULT: token('chrome'), hover: token('chrome-hover'), line: token('chrome-line'), ink: token('chrome-ink') },
        // Single accent for links, active nav and primary actions.
        accent: { DEFAULT: token('accent'), hover: token('accent-hover'), soft: 'rgb(var(--accent) / 0.12)', ink: token('accent-ink') },
        // Severity / status: reserved, always shipped with icon + label.
        sev: {
          critical: token('sev-critical'),
          high: token('sev-high'),
          medium: token('sev-medium'),
          low: token('sev-low'),
        },
        ok: token('ok'),
        warn: token('warn'),
        bad: token('bad'),
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', '"Segoe UI"', 'Roboto', 'Ubuntu', '"Helvetica Neue"', 'Arial', 'sans-serif'],
        mono: ['ui-monospace', 'SFMono-Regular', '"Cascadia Mono"', '"DejaVu Sans Mono"', 'Menlo', 'Consolas', 'monospace'],
      },
      boxShadow: {
        card: '0 1px 2px rgb(var(--shadow) / 0.06)',
        overlay: '0 16px 48px rgb(var(--shadow) / 0.28)',
      },
    },
  },
  plugins: [],
};
