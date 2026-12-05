import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig(async () => {
  const migrations = await readD1Migrations("./migrations");
  return {
    plugins: [
      cloudflareTest({
        wrangler: { configPath: "./wrangler.jsonc" },
        miniflare: { bindings: { TEST_MIGRATIONS: migrations, APP_URL: "http://localhost:8787", ENVIRONMENT: "dev", ADMIN_EMAILS: "admin@qshift.test", PROBE_URL: "http://probe.test", PROBE_TOKEN: "probe-test-token", SIGNING_KEY: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=" } },
      }),
    ],
    //the first request of a file builds the worker, which can take over 5 s on a slow disk
    test: { setupFiles: ["./test/apply-migrations.ts"], testTimeout: 30000 },
  };
});
