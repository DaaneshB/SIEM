import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "node:path";

// One self-contained HTML file with the sample-data shim compiled in, so
// the layout can be inspected without a running collector. Never the thing
// that gets served: `npm run build` uses vite.config.ts and drops the shim.
export default defineConfig({
  plugins: [react()],
  resolve: { alias: { "@": path.resolve(__dirname, "./src") } },
  define: { "import.meta.env.VITE_MOCK": JSON.stringify("1") },
  build: {
    outDir: path.resolve(__dirname, "../.preview"),
    emptyOutDir: true,
    assetsInlineLimit: 100_000_000,
    cssCodeSplit: false,
    rollupOptions: { output: { inlineDynamicImports: true } },
  },
});
