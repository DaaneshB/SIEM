import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "node:path";

// Vite on 5173, Flask on 5100. Everything under /api is proxied, so the app
// talks to one origin in development and in production alike -- no CORS, no
// base-URL switch, and the same fetch() calls work when Flask serves the
// built bundle.
export default defineConfig({
  plugins: [react()],
  resolve: { alias: { "@": path.resolve(__dirname, "./src") } },
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:5100",
        changeOrigin: true,
      },
    },
  },
  build: {
    // Built into the Flask app's static tree, so `soc-dashboard` serves the
    // compiled UI without knowing React exists.
    outDir: path.resolve(__dirname, "../soc_core/dashboard/static/ui"),
    emptyOutDir: true,
    rollupOptions: {
      output: {
        // recharts plus its d3 dependencies are roughly three quarters of
        // the bundle, and four of the nine views never touch them. Split out
        // so the shell and the tables load without waiting on the charts.
        manualChunks: {
          charts: ["recharts"],
          react: ["react", "react-dom", "react/jsx-runtime"],
        },
      },
    },
  },
});
