import { test, expect } from "@playwright/test";

// A web contract served top-level on its own origin
// (`http://<base32(contract-id)>.localhost:<port>/`) with no shell page or
// iframe around it (crates/core/src/server/contract_origins.rs). Driven by
// `contract_origin_via_playwright` in crates/core/tests/playwright_shell.rs.

const contractOriginUrl = process.env.FREENET_CONTRACT_ORIGIN_URL;

test.beforeEach(() => {
  test.skip(
    !contractOriginUrl,
    "FREENET_CONTRACT_ORIGIN_URL not set (run via the Rust harness)",
  );
});

test("@contract-origin the fixture loads top-level with no shell iframe and an auth token", async ({
  page,
}) => {
  const resp = await page.goto(contractOriginUrl!);
  expect(resp?.status()).toBe(200);

  await expect(page.locator("iframe#app")).toHaveCount(0);
  await expect(page.locator("#title")).toHaveText("Freenet shell fixture");
  await expect(page).toHaveTitle("Freenet shell smoke-test fixture");

  const token = await page.evaluate(
    () => (window as unknown as { __FREENET_AUTH_TOKEN__?: unknown }).__FREENET_AUTH_TOKEN__,
  );
  expect(typeof token).toBe("string");
  expect((token as string).length).toBeGreaterThan(0);
});

test("@contract-origin localStorage persists across reload", async ({ page }) => {
  await page.goto(contractOriginUrl!);
  await page.evaluate(() => localStorage.setItem("__freenet_origin_probe", "kept"));
  await page.reload();
  expect(
    await page.evaluate(() => localStorage.getItem("__freenet_origin_probe")),
  ).toBe("kept");
});

test("@contract-origin is isolated on its own .localhost origin", async ({
  page,
}) => {
  await page.goto(contractOriginUrl!);
  const expected = new URL(contractOriginUrl!);
  const origin = await page.evaluate(() => location.origin);

  expect(origin).toBe(expected.origin);
  expect(origin.endsWith(`.localhost:${expected.port}`)).toBe(true);
  expect(origin).not.toBe(`http://localhost:${expected.port}`);
  expect(new URL(origin).hostname).toMatch(/^[a-z2-7]{52}\.localhost$/);

  const html = await page.evaluate(async () => (await fetch("/")).text());
  expect(html).toContain("Freenet shell smoke-test fixture");
  expect(html).not.toContain("<iframe");
});

test("@contract-origin page can open the command WebSocket with its auth token", async ({
  page,
}) => {
  await page.goto(contractOriginUrl!);
  const result = await page.evaluate(
    () =>
      new Promise<string>((resolve) => {
        const token = (window as unknown as { __FREENET_AUTH_TOKEN__: string })
          .__FREENET_AUTH_TOKEN__;
        const ws = new WebSocket(
          `ws://${location.host}/v1/contract/command?encodingProtocol=native&authToken=${encodeURIComponent(token)}`,
        );
        const timer = setTimeout(() => resolve("timeout"), 15_000);
        ws.onopen = () => {
          clearTimeout(timer);
          ws.close();
          resolve("open");
        };
        ws.onerror = () => {
          clearTimeout(timer);
          resolve("failed");
        };
      }),
  );
  expect(result).toBe("open");
});
