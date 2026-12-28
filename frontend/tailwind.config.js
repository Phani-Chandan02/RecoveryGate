/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ['"Plus Jakarta Sans"', "Inter", "system-ui", "-apple-system", "sans-serif"],
        mono: ['"JetBrains Mono"', "ui-monospace", "SFMono-Regular", "monospace"],
      },
      colors: {
        obsidian: {
          950: "#060A13",
          900: "#0B1221",
          850: "#101A2E",
          800: "#16233D",
        },
        cyanice: {
          400: "#38BDF8",
          300: "#7DD3FC",
        },
        aquaglass: {
          500: "#14B8A6",
          400: "#2DD4BF",
          300: "#5EEAD4",
        },
      },
      boxShadow: {
        glass: "0 14px 40px -14px rgba(4, 15, 36, 0.72), 0 0 0 1px rgba(148, 163, 184, 0.14)",
        "glass-teal": "0 16px 42px -12px rgba(20, 184, 166, 0.24), 0 0 0 1px rgba(45, 212, 191, 0.24)",
        "glass-rose": "0 16px 40px -14px rgba(244, 63, 94, 0.26), 0 0 0 1px rgba(251, 113, 133, 0.26)",
        "glass-amber": "0 16px 40px -14px rgba(245, 158, 11, 0.22), 0 0 0 1px rgba(251, 191, 36, 0.26)",
      },
      transitionTimingFunction: {
        spring: "cubic-bezier(0.22, 1, 0.36, 1)",
      },
    },
  },
  plugins: [],
};
