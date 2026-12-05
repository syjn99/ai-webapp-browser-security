/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        canvas: '#f6f7f9',
        primary: {
          50: '#eff8f6',
          100: '#d7ece6',
          200: '#b0d9cf',
          300: '#7fbfb2',
          400: '#4da293',
          500: '#2b8678',
          600: '#1f6e62',
          700: '#1b5850',
          800: '#174540',
          900: '#133531',
        },
        ink: {
          50: '#f7f8f9',
          100: '#eef0f3',
          200: '#dde1e7',
          300: '#c2c9d3',
          400: '#9aa4b2',
          500: '#6f7a8a',
          600: '#556070',
          700: '#3f4956',
          800: '#2b3340',
          900: '#1b212b',
        },
        danger: {
          50: '#fef2f2',
          100: '#fee2e2',
          400: '#f87171',
          500: '#ef4444',
          600: '#dc2626',
          700: '#b91c1c',
        },
      },
      fontFamily: {
        sans: [
          'Inter',
          'ui-sans-serif',
          'system-ui',
          '-apple-system',
          'Segoe UI',
          'Roboto',
          'Helvetica Neue',
          'Arial',
          'sans-serif',
        ],
      },
    },
  },
  plugins: [],
};
