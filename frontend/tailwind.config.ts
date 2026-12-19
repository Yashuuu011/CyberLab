import type { Config } from 'tailwindcss';

export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        cyber: {
          bg: '#060a12',
          panel: '#0d1424',
          border: '#1e2a42',
          accent: '#22d3ee',
          success: '#10b981',
          warn: '#f59e0b',
          danger: '#ef4444',
        },
      },
    },
  },
  plugins: [],
} satisfies Config;

