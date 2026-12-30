import { defineConfig } from "vite";

// Bundles the home page's 3D core for the static website. The result is
// committed, because GitHub Pages serves website/ as it is, with no build.
export default defineConfig({
  publicDir: false,
  build: {
    outDir: "../website/assets", emptyOutDir: false, chunkSizeWarningLimit: 1200,
    modulePreload: false,
    rollupOptions: { input: "site/home.ts", output: { entryFileNames: "core.js" } },
  },
});
