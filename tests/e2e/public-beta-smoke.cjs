"use strict";

// Public-page smoke coverage only; no beta credentials are used by this check.

const { chromium } = require("playwright");

(async () => {
  const baseUrl = process.env.TRUVELL_PUBLIC_URL;
  if (!baseUrl) throw new Error("TRUVELL_PUBLIC_URL is required");

  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
  const failures = [];

  try {
    const response = await page.goto(baseUrl, {
      waitUntil: "domcontentloaded",
      timeout: 120000
    });
    if (!response || !response.ok()) {
      throw new Error(`Public beta returned HTTP ${response ? response.status() : "no response"}`);
    }

    const title = await page.title();
    if (!title.includes("Truvell")) failures.push(`Unexpected page title: ${title}`);

    for (const selector of [
      "#apiKey", "#connect", "#disconnect", "#prompt", "#send",
      "#auditReceiptStatus", "#auditReceiptDetails"
    ]) {
      if (await page.locator(selector).count() !== 1) {
        failures.push(`Expected exactly one ${selector}`);
      }
    }

    if (await page.locator("#apiKey").getAttribute("type") !== "password") {
      failures.push("Beta access field is not a password input");
    }
    if (!(await page.locator("#prompt").isDisabled())) {
      failures.push("Prompt input should remain disabled before beta access");
    }
    if (!(await page.locator("#send").isDisabled())) {
      failures.push("Send button should remain disabled before beta access");
    }
    if (!(await page.locator("#connect").isVisible())) {
      failures.push("Connect button is not visible before beta access");
    }
    if (!(await page.getByText("Evidence before assurance", { exact: false }).first().isVisible())) {
      failures.push("Truthfulness positioning is not visible");
    }

    const browserStorage = await page.evaluate(() => ({
      localStorageKeys: Object.keys(localStorage),
      sessionStorageKeys: Object.keys(sessionStorage)
    }));
    if (browserStorage.localStorageKeys.length || browserStorage.sessionStorageKeys.length) {
      failures.push("Unexpected browser storage entries exist on initial page load");
    }

    if (failures.length) throw new Error(failures.join("\n"));
    console.log("PASS: Truvell public beta loads and its unauthenticated safety baseline is intact.");
  } catch (error) {
    await page.screenshot({ path: "playwright-public-beta-failure.png", fullPage: true }).catch(() => {});
    throw error;
  } finally {
    await browser.close();
  }
})().catch(error => {
  console.error(error);
  process.exit(1);
});
