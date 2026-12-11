const os = require("node:os");
const path = require("node:path");
const { defineConfig } = require("@playwright/test");

module.exports = defineConfig({
  testDir: __dirname,
  outputDir: path.join(os.tmpdir(), "gatekeeper-plugin-ui-e2e"),
  reporter: "list",
  fullyParallel: true,
  forbidOnly: true,
  use: {
    browserName: "chromium",
    colorScheme: "dark",
    locale: "en-GB",
    timezoneId: "UTC",
  },
});
