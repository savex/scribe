// Pictures for the readme and the guides (scripts/gen-readme-screenshots.sh).
import { defineConfig } from "@playwright/test";
import base from "./playwright.config";

export default defineConfig(base, {
  testMatch: ["readme/**/*.spec.ts"],
  use: { deviceScaleFactor: 2 },
});
