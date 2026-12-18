// Vite for the desktop front end (ui-spec 4) and its Vitest component tests. Tauri loads the
// built `dist/` (custom protocol, strict CSP) or, in `tauri dev`, this dev server.
import { defineConfig } from "vitest/config";
import { svelte } from "@sveltejs/vite-plugin-svelte";
import { svelteTesting } from "@testing-library/svelte/vite";

export default defineConfig({
  plugins: [svelte(), svelteTesting()],
  clearScreen: false,
  server: { port: 5173, strictPort: true, host: "127.0.0.1" },
  build: {
    outDir: "dist",
    target: ["safari16", "chrome111"],
    // No inline assets: the CSP allows nothing but the app's own files.
    assetsInlineLimit: 0,
    sourcemap: false,
  },
  test: {
    environment: "jsdom",
    include: ["tests/components/**/*.test.ts"],
    setupFiles: ["tests/components/setup.ts"],
  },
});
