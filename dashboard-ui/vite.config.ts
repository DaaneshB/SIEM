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
        // React in a file of its own. When only "react" and "react-dom" were
        // named here, React's code ended up in the file of the charts, and
        // every page waited for that. The charts need no rule: the pages that
        // draw one load them, and only the parts of recharts that are used.
        manualChunks: (id) =>
          (/node_modules[\\/](react|react-dom|scheduler)[\\/]/.test(id) ? "react" : undefined),
      },
    },
  },
});
