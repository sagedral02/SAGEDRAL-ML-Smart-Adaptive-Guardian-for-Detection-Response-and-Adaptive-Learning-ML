/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        // Light console surfaces.
        canvas: '#f3f3f7',
        surface: '#ffffff',
        raised: '#f7f7fa',
        line: '#e3e3ea',
        ink: '#1f1d2b',
        muted: '#6e6b82',
        // Dark top bar ("chrome").
        chrome: { DEFAULT: '#241a34', hover: '#33274a' },
        // Single purple accent for links, active nav and primary actions.
        accent: { DEFAULT: '#6f42e0', hover: '#5d33cc', soft: 'rgba(111,66,224,0.10)' },
        sev: {
          critical: '#d42b2b',
          high: '#ef6c1a',
          medium: '#b8920a',
          low: '#8c8aa0',
        },
        ok: '#16a34a',
        warn: '#d97706',
        bad: '#d42b2b',
      },
      fontFamily: {
        sans: ['Lato', 'system-ui', '-apple-system', '"Segoe UI"', 'Roboto', 'Ubuntu', '"Helvetica Neue"', 'Arial', 'sans-serif'],
        mono: ['ui-monospace', 'SFMono-Regular', '"Cascadia Mono"', '"DejaVu Sans Mono"', 'Menlo', 'Consolas', 'monospace'],
      },
      boxShadow: {
        card: '0 1px 2px rgba(31,29,43,0.04)',
        overlay: '0 16px 48px rgba(20,16,40,0.18)',
      },
    },
  },
  plugins: [],
};
