/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        bg: {
          900: '#101827',
          800: '#172033',
          700: '#1E293B',
          600: '#64748B',
        },
        accent: {
          500: '#0F766E',
          600: '#115E59',
          400: '#2DD4BF',
        },
        severity: {
          critical: '#B91C1C',
          high: '#EA580C',
          medium: '#CA8A04',
          low: '#0F766E',
          info: '#64748B',
        },
      },
    },
  },
  plugins: [],
}
