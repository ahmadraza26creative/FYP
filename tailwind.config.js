export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Inter", "ui-sans-serif", "system-ui", "sans-serif"]
      },
      colors: {
        paper: "var(--color-bg)",
        linen: "var(--color-surface)",
        card: "var(--color-card)",
        graphite: "var(--color-text)",
        graphiteSoft: "var(--color-text-secondary)",
        goldSoft: "#E4C14A",
        borderSoft: "var(--color-border)",
        greenOk: "var(--color-success)",
        amberWarn: "var(--color-warning)",
        redAttack: "var(--color-danger)",
        darkPanel: "var(--color-dark-panel)",
        sidebar: "var(--color-sidebar)",
        sidebarText: "var(--color-sidebar-text)",
        sidebarMuted: "var(--color-sidebar-muted)",
        inkMuted: "var(--color-text-secondary)"
      },
      boxShadow: {
        soft: "0 18px 60px rgba(31,31,31,0.08)",
        lift: "0 14px 34px rgba(31,31,31,0.10)"
      }
    }
  },
  plugins: []
};
