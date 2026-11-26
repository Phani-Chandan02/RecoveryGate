/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        navy: {
          950: "#0A1120",
          900: "#0F172A",
          800: "#1E293B",
        },
      },
    },
  },
  plugins: [],
};
