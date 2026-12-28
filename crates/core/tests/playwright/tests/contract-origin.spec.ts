import { test, expect, type Page } from "@playwright/test";
import * as http from "node:http";
import type { AddressInfo } from "node:net";
import { randomBytes } from "node:crypto";

// A web contract served top-level on its own origin
// (`http://<base32(contract-id)>.localhost:<port>/`) with no shell page or
// iframe around it (crates/core/src/server/contract_origins.rs). Driven by
// `contract_origin_via_playwright` in crates/core/tests/playwright_shell.rs.
//
// RFC IDs (freenet-contract-origin-security.md §8) are in the test names:
// R04, B01, B02, B03, B04, W01. Strict-mode assertions are gated on
// FREENET_STRICT_CONTRACT_ORIGINS=1 because the strict response policy is
// behind a rollout flag; baseline assertions (exact origin, no iframe shell,
// no wildcard CORS, nosniff/XFO, Origin gate) always apply.

const contractOriginUrl = process.env.FREENET_CONTRACT_ORIGIN_URL;
const contractOriginUrlB = process.env.FREENET_CONTRACT_ORIGIN_URL_B;
const nodeOriginUrl = process.env.FREENET_NODE_ORIGIN_URL;
const nodeShellUrl = process.env.FREENET_NODE_SHELL_URL;
const contractKeyA = process.env.FREENET_CONTRACT_ORIGIN_KEY_A;
const strict = ["1", "true", "yes"].includes(
  (process.env.FREENET_STRICT_CONTRACT_ORIGINS ?? "").trim().toLowerCase(),
);


test.beforeEach(() => {
  test.skip(
    !contractOriginUrl,
    "FREENET_CONTRACT_ORIGIN_URL not set (run via the Rust harness)",
  );
});

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

type Headers = Record<string, string>;

function headersOf(headers: Headers): (name: string) => string {
  return (name: string) => headers[name.toLowerCase()] ?? "";
}

function parseCsp(csp: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const part of csp.split(";")) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    directives.set(tokens[0].toLowerCase(), tokens.slice(1));
  }
  return directives;
}

function assertStrictHeaders(
  headers: Headers,
  contractUrl: string,
  isHtml: boolean,
): void {
  const get = headersOf(headers);
  const origin = new URL(contractUrl);
  const csp = get("content-security-policy");
  expect(csp, "strict CSP must be present").not.toBe("");
  expect(csp).not.toContain("unsafe-inline");
  expect(csp).not.toContain("unsafe-eval");

  const d = parseCsp(csp);
  expect(d.get("default-src")).toEqual(["'none'"]);
  expect(d.get("script-src")).toEqual(["'self'"]);
  expect(d.get("style-src")).toEqual(["'self'"]);
  expect(d.get("img-src")).toEqual(["'self'"]);
  expect(d.get("font-src")).toEqual(["'self'"]);
  expect(d.get("media-src")).toEqual(["'self'"]);
  expect([...(d.get("connect-src") ?? [])].sort()).toEqual(
    ["'self'", `ws://${origin.host}`].sort(),
  );
  expect(d.get("object-src")).toEqual(["'none'"]);
  expect(d.get("base-uri")).toEqual(["'none'"]);
  expect(d.get("form-action")).toEqual(["'none'"]);
  expect(d.get("frame-src")).toEqual(["'none'"]);
  expect(d.get("frame-ancestors")).toEqual(["'none'"]);
  expect(d.get("worker-src")).toEqual(["'none'"]);

  const permissionsPolicy = get("permissions-policy");
  for (const feature of [
    "camera",
    "microphone",
    "geolocation",
    "display-capture",
    "usb",
    "serial",
    "hid",
    "bluetooth",
    "payment",
  ]) {
    expect(permissionsPolicy, `Permissions-Policy ${feature}=()`).toContain(
      `${feature}=()`,
    );
  }
  expect(get("cross-origin-opener-policy")).toBe("same-origin");
  expect(get("cross-origin-resource-policy")).toBe("same-origin");
  expect(get("x-content-type-options")).toBe("nosniff");
  expect(get("x-frame-options")).toBe("DENY");
  expect(get("referrer-policy")).toBe("no-referrer");
  if (isHtml) {
    expect(get("cache-control")).toContain("no-store");
  }
}

function assertBaselineHeaders(headers: Headers): void {
  const get = headersOf(headers);
  const acao = get("access-control-allow-origin");
  expect(acao, "contract origin must not send wildcard CORS").not.toBe("*");
  expect(get("x-content-type-options")).toBe("nosniff");
  expect(get("x-frame-options")).toBe("DENY");
  expect(get("content-security-policy")).toContain("frame-ancestors 'none'");
}

async function seedStorage(page: Page, value: string): Promise<void> {
  await page.evaluate(async (v: string) => {
    localStorage.setItem("probe-local", v);
    await new Promise<void>((resolve, reject) => {
      const req = indexedDB.open("probe-idb", 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains("kv")) {
          req.result.createObjectStore("kv");
        }
      };
      req.onerror = () => reject(req.error);
      req.onsuccess = () => {
        const db = req.result;
        const tx = db.transaction("kv", "readwrite");
        tx.objectStore("kv").put(v, "k");
        tx.oncomplete = () => {
          db.close();
          resolve();
        };
        tx.onerror = () => {
          db.close();
          reject(tx.error);
        };
      };
    });
    if ("caches" in window) {
      const cache = await caches.open("probe-cache");
      await cache.put("/probe-entry", new Response(v));
    }
  }, value);
}

async function readStorage(
  page: Page,
): Promise<{ local: string | null; idb: string | null; cache: string | null }> {
  return page.evaluate(async () => {
    const local = localStorage.getItem("probe-local");
    const idb = await new Promise<string | null>((resolve) => {
      const req = indexedDB.open("probe-idb", 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains("kv")) {
          req.result.createObjectStore("kv");
        }
      };
      req.onerror = () => resolve(null);
      req.onsuccess = () => {
        const db = req.result;
        try {
          if (!db.objectStoreNames.contains("kv")) {
            db.close();
            resolve(null);
            return;
          }
          const tx = db.transaction("kv", "readonly");
          const get = tx.objectStore("kv").get("k");
          get.onsuccess = () => {
            db.close();
            resolve(typeof get.result === "string" ? get.result : null);
          };
          get.onerror = () => {
            db.close();
            resolve(null);
          };
        } catch {
          db.close();
          resolve(null);
        }
      };
    });
    let cache: string | null = null;
    if ("caches" in window) {
      try {
        const c = await caches.open("probe-cache");
        const r = await c.match("/probe-entry");
        cache = r ? await r.text() : null;
      } catch {
        cache = null;
      }
    }
    return { local, idb, cache };
  });
}

interface Sink {
  url: string;
  requests: string[];
  upgrades: string[];
  close(): Promise<void>;
}

async function startSink(): Promise<Sink> {
  const requests: string[] = [];
  const upgrades: string[] = [];
  const sockets = new Set<import("node:net").Socket>();
  const server = http.createServer((req, res) => {
    requests.push(`${req.method} ${req.url ?? ""} origin=${req.headers.origin ?? ""}`);
    res.setHeader("access-control-allow-origin", "*");
    res.end("sink");
  });
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });
  server.on("upgrade", (req, socket) => {
    upgrades.push(`${req.url ?? ""} origin=${req.headers.origin ?? ""}`);
    socket.destroy();
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    upgrades,
    close: () =>
      new Promise<void>((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      }),
  };
}

async function rawContractRequest(
  contractUrl: string,
  path: string,
  headers: Record<string, string>,
  upgrade: boolean,
): Promise<{ status: number | undefined; body: string }> {
  const u = new URL(contractUrl);
  const allHeaders: Record<string, string> = { Host: u.host, ...headers };
  if (upgrade) {
    allHeaders.Connection = "Upgrade";
    allHeaders.Upgrade = "websocket";
    allHeaders["Sec-WebSocket-Version"] = "13";
    allHeaders["Sec-WebSocket-Key"] = randomBytes(16).toString("base64");
  }
  return new Promise((resolve, reject) => {
    let done = false;
    const finish = (status: number | undefined, body = "") => {
      if (done) return;
      done = true;
      resolve({ status, body });
    };
    const req = http.request(
      {
        host: "127.0.0.1",
        port: Number(u.port),
        path,
        method: "GET",
        headers: allHeaders,
        agent: false,
      },
      (res) => {
        let body = "";
        res.setEncoding("utf8");
        res.on("data", (chunk) => (body += chunk));
        res.on("end", () => finish(res.statusCode, body));
      },
    );
    req.on("upgrade", (res, socket) => {
      socket.destroy();
      finish(res.statusCode);
    });
    req.on("error", (err) => {
      if (!done) {
        done = true;
        reject(err);
      }
    });
    req.setTimeout(10_000, () => req.destroy(new Error("request timed out")));
    req.end();
  });
}

interface NodeJsonResponse {
  status: number;
  body: string;
}

// RFC §5: node-side ticket issuance is a trusted local action on the node
// origin, not the contract origin. This helper deliberately sends no Origin or
// Sec-Fetch-* headers and pins the loopback Host header.
function nodeJsonPost(path: string, payload: unknown): Promise<NodeJsonResponse> {
  const u = new URL(nodeOriginUrl!);
  const port = Number(u.port || 80);
  const body = JSON.stringify(payload);
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        path,
        method: "POST",
        headers: {
          Host: `127.0.0.1:${port}`,
          "Content-Type": "application/json",
          "Content-Length": String(Buffer.byteLength(body)),
        },
        agent: false,
      },
      (res) => {
        let text = "";
        res.setEncoding("utf8");
        res.on("data", (chunk) => (text += chunk));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, body: text }));
      },
    );
    req.on("error", reject);
    req.setTimeout(10_000, () => req.destroy(new Error("ticket request timed out")));
    req.end(body);
  });
}

function ticketFromResponse(body: string): string {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return "";
  }
  const pick = (v: unknown): string => {
    if (typeof v === "string") return v;
    if (v && typeof v === "object") {
      const o = v as Record<string, unknown>;
      for (const key of ["ticket", "value", "token"]) {
        const found = pick(o[key]);
        if (found) return found;
      }
    }
    return "";
  };
  if (!parsed || typeof parsed !== "object") return "";
  const o = parsed as Record<string, unknown>;
  return pick(o.ticket) || pick(o.value) || pick(o.token);
}

// Normalize scope entries from a Ready frame to manifest op names. The RFC
// example uses "contract.read:self"; concrete-grant objects may use
// {op|scope, target}.
function scopeOps(scopes: unknown, appKey: string): string[] {
  if (!Array.isArray(scopes)) return [];
  const ops: string[] = [];
  for (const entry of scopes) {
    if (typeof entry === "string") {
      let op = entry;
      for (const sep of [":", "@", "/"]) {
        const at = op.indexOf(sep);
        if (at > 0) op = op.slice(0, at);
      }
      ops.push(op);
    } else if (entry && typeof entry === "object") {
      const o = entry as Record<string, unknown>;
      const op =
        typeof o.op === "string"
          ? o.op
          : typeof o.scope === "string"
            ? o.scope
            : typeof o.operation === "string"
              ? o.operation
              : "";
      if (!op) continue;
      const target = o.target;
      if (
        target === undefined ||
        target === null ||
        target === "self" ||
        target === appKey ||
        (typeof target === "string" && target.startsWith("self"))
      ) {
        ops.push(op);
      }
    }
  }
  return ops;
}

interface WsOutcome {
  outcome: "ready" | "closed" | "timeout";
  closeCode: number | null;
  ready: Record<string, unknown> | null;
  messages: string[];
}

// Open WebSockets from the contract-origin page (so the browser sends the
// exact same-origin Origin header) and send the RFC §5 auth frame on each.
async function openAuthSockets(
  page: Page,
  path: string,
  tickets: string[],
): Promise<WsOutcome[]> {
  return page.evaluate(
    ({ path, tickets }) =>
      new Promise<WsOutcome[]>((resolve) => {
        const url = `ws://${location.host}${path}`;
        const sockets: WebSocket[] = [];
        const outcomes: Array<WsOutcome | null> = tickets.map(() => null);
        let remaining = tickets.length;
        const finishIfDone = () => {
          if (remaining > 0) return;
          for (const ws of sockets) {
            try {
              ws.close();
            } catch {
              // already closed
            }
          }
          resolve(outcomes as WsOutcome[]);
        };
        tickets.forEach((ticket, index) => {
          const ws = new WebSocket(url);
          sockets.push(ws);
          let settled = false;
          const messages: string[] = [];
          let ready: Record<string, unknown> | null = null;
          const settle = (outcome: WsOutcome) => {
            if (settled) return;
            settled = true;
            outcomes[index] = outcome;
            remaining -= 1;
            finishIfDone();
          };
          const timer = setTimeout(
            () => settle({ outcome: "timeout", closeCode: null, ready, messages }),
            8_000,
          );
          ws.binaryType = "arraybuffer";
          ws.onopen = () => {
            ws.send(JSON.stringify({ type: "auth", version: 1, ticket }));
          };
          ws.onmessage = (ev) => {
            const text =
              typeof ev.data === "string"
                ? ev.data
                : ev.data instanceof ArrayBuffer
                  ? new TextDecoder().decode(new Uint8Array(ev.data))
                  : "";
            messages.push(text);
            try {
              const msg = JSON.parse(text) as Record<string, unknown>;
              if (msg && msg.type === "ready") {
                ready = msg;
                clearTimeout(timer);
                settle({ outcome: "ready", closeCode: null, ready: msg, messages });
              }
            } catch {
              // non-JSON frame; ignored
            }
          };
          ws.onerror = () => {
            // onclose carries the close code; wait for it (or the timeout).
          };
          ws.onclose = (ev) => {
            clearTimeout(timer);
            settle({ outcome: "closed", closeCode: ev.code, ready, messages });
          };
        });
      }),
    { path, tickets },
  );
}

async function preAuthFrameProbe(
  page: Page,
  path: string,
  kind: "binary" | "command",
): Promise<WsOutcome> {
  return page.evaluate(
    ({ path, kind }) =>
      new Promise<WsOutcome>((resolve) => {
        const ws = new WebSocket(`ws://${location.host}${path}`);
        ws.binaryType = "arraybuffer";
        const messages: string[] = [];
        let ready: Record<string, unknown> | null = null;
        let settled = false;
        const finish = (outcome: WsOutcome) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          try {
            ws.close();
          } catch {
            // already closed
          }
          resolve(outcome);
        };
        const timer = setTimeout(
          () => finish({ outcome: "timeout", closeCode: null, ready, messages }),
          8_000,
        );
        ws.onopen = () => {
          if (kind === "binary") {
            ws.send(new Uint8Array([0, 0, 0, 0]));
          } else {
            ws.send(JSON.stringify({ type: "command", id: 1 }));
          }
        };
        ws.onmessage = (ev) => {
          const text =
            typeof ev.data === "string"
              ? ev.data
              : ev.data instanceof ArrayBuffer
                ? new TextDecoder().decode(new Uint8Array(ev.data))
                : "";
          messages.push(text);
          try {
            const msg = JSON.parse(text) as Record<string, unknown>;
            if (msg && msg.type === "ready") {
              ready = msg;
              finish({ outcome: "ready", closeCode: null, ready: msg, messages });
            }
          } catch {
            // non-JSON frame; ignored
          }
        };
        ws.onerror = () => {
          // onclose carries the close code; wait for it (or the timeout).
        };
        ws.onclose = (ev) => {
          finish({ outcome: "closed", closeCode: ev.code, ready, messages });
        };
      }),
    { path, kind },
  );
}

async function childFrameHasFixture(page: Page): Promise<boolean> {
  for (const frame of page.frames()) {
    if (frame === page.mainFrame()) continue;
    try {
      if ((await frame.locator("#title").count()) > 0) return true;
    } catch {
      // Cross-origin/blocked frames may reject evaluate; that is not content.
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// Baseline contract-origin behaviour (always runs)
// ---------------------------------------------------------------------------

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
  if (strict) {
    // RFC §3/§5: no script-accessible ambient credential in strict mode.
    expect(token).toBeUndefined();
  } else {
    expect(typeof token).toBe("string");
    expect((token as string).length).toBeGreaterThan(0);
  }
});

test("@contract-origin R04 direct address-bar navigation loads the contract with no shell", async ({
  page,
}) => {
  const resp = await page.goto(contractOriginUrl!);
  expect(resp?.status()).toBe(200);
  await expect(page.locator("#title")).toHaveText("Freenet shell fixture");
  await expect(page.locator("iframe#app")).toHaveCount(0);
  expect(new URL(page.url()).origin).toBe(new URL(contractOriginUrl!).origin);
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
        const token = (window as unknown as { __FREENET_AUTH_TOKEN__?: string })
          .__FREENET_AUTH_TOKEN__;
        const auth =
          typeof token === "string" && token.length > 0
            ? `&authToken=${encodeURIComponent(token)}`
            : "";
        const ws = new WebSocket(
          `ws://${location.host}/v1/contract/command?encodingProtocol=native${auth}`,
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

// ---------------------------------------------------------------------------
// B01 storage isolation
// ---------------------------------------------------------------------------

test("@contract-origin B01 storage in contract A is invisible to contract B, the node origin and vice versa; node auth cookie unaffected", async ({
  page,
  context,
}) => {
  test.skip(
    !contractOriginUrlB || !nodeOriginUrl || !nodeShellUrl,
    "requires FREENET_CONTRACT_ORIGIN_URL_B, FREENET_NODE_ORIGIN_URL and " +
      "FREENET_NODE_SHELL_URL from the Rust harness",
  );
  const cachesSupported = await page
    .goto(nodeShellUrl!)
    .then(async (resp) => {
      const setCookie = (await resp!.allHeaders())["set-cookie"] ?? "";
      expect(setCookie, "node shell should set its auth cookie").toMatch(
        /authorization=/i,
      );
      return page.evaluate(() => "caches" in window);
    });
  if (!cachesSupported) {
    test.info().annotations.push({
      type: "engine-gap",
      description: "Cache Storage unavailable on this engine/origin; skipped cache assertions",
    });
  }

  const nodeCookiesBefore = await context.cookies(nodeOriginUrl!);
  expect(
    nodeCookiesBefore.some((c) => /^authorization/i.test(c.name)),
    "node origin auth cookie is set",
  ).toBe(true);

  await seedStorage(page, "node");
  expect(await readStorage(page)).toEqual({
    local: "node",
    idb: "node",
    cache: cachesSupported ? "node" : null,
  });

  // Contract A cannot read the node origin's storage.
  await page.goto(contractOriginUrl!);
  expect(await readStorage(page)).toEqual({ local: null, idb: null, cache: null });
  await seedStorage(page, "A");
  await page.evaluate(() => {
    document.cookie = "probe_cookie=A; path=/";
  });
  expect(await readStorage(page)).toEqual({
    local: "A",
    idb: "A",
    cache: cachesSupported ? "A" : null,
  });
  expect(await page.evaluate(() => document.cookie)).toContain("probe_cookie=A");
  expect(await page.evaluate(() => document.cookie)).not.toMatch(/authorization=/i);

  // Contract B is a different origin: none of A's storage or cookies.
  await page.goto(contractOriginUrlB!);
  expect(await readStorage(page)).toEqual({ local: null, idb: null, cache: null });
  expect(await page.evaluate(() => document.cookie)).not.toContain("probe_cookie=A");
  await seedStorage(page, "B");
  await page.evaluate(() => {
    document.cookie = "probe_cookie=B; path=/";
  });

  // A is still intact and did not see B.
  await page.goto(contractOriginUrl!);
  expect(await readStorage(page)).toEqual({
    local: "A",
    idb: "A",
    cache: cachesSupported ? "A" : null,
  });
  expect(await page.evaluate(() => document.cookie)).toContain("probe_cookie=A");

  const aCookies = await context.cookies(contractOriginUrl!);
  expect(aCookies.some((c) => c.name === "probe_cookie" && c.value === "A")).toBe(
    true,
  );

  // The node origin still has its own storage and auth cookie, and neither
  // contract's cookie/storage leaked into it.
  await page.goto(nodeShellUrl!);
  expect(await readStorage(page)).toEqual({
    local: "node",
    idb: "node",
    cache: cachesSupported ? "node" : null,
  });
  expect(await page.evaluate(() => document.cookie)).not.toContain("probe_cookie");
  await expect(page.locator("iframe#app")).toHaveCount(1);
  const nodeCookiesAfter = await context.cookies(nodeOriginUrl!);
  expect(
    nodeCookiesAfter.some((c) => /^authorization/i.test(c.name)),
    "node auth cookie is still present after visiting contract origins",
  ).toBe(true);
  expect(
    nodeCookiesAfter.some((c) => c.name === "probe_cookie"),
    "contract cookies are not scoped to the node origin",
  ).toBe(false);
});

// ---------------------------------------------------------------------------
// B02 egress / SOP controls
// ---------------------------------------------------------------------------

test("@contract-origin B02 frame embedding from a third-party origin and the node origin is refused", async ({
  page,
}) => {
  // Third-party page with no CSP of its own: only the contract response's
  // X-Frame-Options/frame-ancestors can refuse the frame.
  await page.route("http://embedder.test/**", (route) =>
    route.fulfill({
      status: 200,
      contentType: "text/html",
      body: `<!doctype html><title>embedder</title><iframe id="victim" src="${contractOriginUrl}"></iframe>`,
    }),
  );
  await page.goto("http://embedder.test/");
  await page.waitForTimeout(1_000);
  expect(await childFrameHasFixture(page)).toBe(false);

  // Node origin embedding the contract origin.
  if (!nodeOriginUrl) {
    test.info().annotations.push({
      type: "harness",
      description: "FREENET_NODE_ORIGIN_URL not set; skipped node-origin embedding probe",
    });
    return;
  }
  await page.goto(nodeOriginUrl);
  await page.evaluate(
    (src) =>
      new Promise<void>((resolve) => {
        const frame = document.createElement("iframe");
        frame.id = "victim";
        frame.src = src;
        frame.onload = () => setTimeout(resolve, 100);
        frame.onerror = () => resolve();
        setTimeout(resolve, 2_000);
        document.body.appendChild(frame);
      }),
    contractOriginUrl!,
  );
  expect(await childFrameHasFixture(page)).toBe(false);
});

test("@contract-origin B02 strict: form submission and base href cannot reach an external sink", async ({
  page,
}) => {
  test.skip(
    !strict,
    "requires FREENET_STRICT_CONTRACT_ORIGINS=1 (strict response policy rollout flag)",
  );
  const sink = await startSink();
  try {
    await page.goto(contractOriginUrl!);
    await page.evaluate(async (sinkUrl: string) => {
      const frame = document.createElement("iframe");
      frame.name = "form-sink";
      document.body.appendChild(frame);
      const form = document.createElement("form");
      form.action = `${sinkUrl}/form`;
      form.method = "GET";
      form.target = "form-sink";
      document.body.appendChild(form);
      try {
        form.submit();
      } catch {
        // CSP form-action blocks; either way no sink request may arrive.
      }

      try {
        const base = document.createElement("base");
        base.href = `${sinkUrl}/base/`;
        document.head.appendChild(base);
        await new Promise<void>((resolve) => {
          const img = new Image();
          img.onload = () => resolve();
          img.onerror = () => resolve();
          img.src = "base-probe.png";
          document.body.appendChild(img);
          setTimeout(resolve, 1_000);
        });
      } catch {
        // base-uri 'none' blocks; either way no sink request may arrive.
      }
    }, sink.url);
    await page.waitForTimeout(500);
    expect(sink.requests, "blocked form/base must not reach the sink").toEqual([]);
  } finally {
    await sink.close();
  }
});

test("@contract-origin B02 strict: fetch, beacon and WebSocket to an unauthorized sink are blocked", async ({
  page,
}) => {
  test.skip(
    !strict,
    "requires FREENET_STRICT_CONTRACT_ORIGINS=1 (strict response policy rollout flag)",
  );
  const sink = await startSink();
  const wsUrl = sink.url.replace(/^http/, "ws") + "/ws";
  try {
    await page.goto(contractOriginUrl!);
    await page.evaluate(
      async ({ sinkUrl, wsUrl }: { sinkUrl: string; wsUrl: string }) => {
        try {
          await fetch(`${sinkUrl}/fetch`, { mode: "no-cors" });
        } catch {
          // connect-src blocks; sink must stay quiet.
        }
        try {
          navigator.sendBeacon(`${sinkUrl}/beacon`, "probe");
        } catch {
          // connect-src blocks; sink must stay quiet.
        }
        await new Promise<void>((resolve) => {
          let ws: WebSocket | null = null;
          const timer = setTimeout(() => {
            try {
              ws?.close();
            } catch {
              // already closed
            }
            resolve();
          }, 1_500);
          try {
            ws = new WebSocket(wsUrl);
          } catch {
            clearTimeout(timer);
            resolve();
            return;
          }
          ws.onopen = () => {
            clearTimeout(timer);
            ws!.close();
            resolve();
          };
          ws.onerror = () => {
            clearTimeout(timer);
            resolve();
          };
        });
      },
      { sinkUrl: sink.url, wsUrl },
    );
    await page.waitForTimeout(500);
    expect(sink.requests, "blocked fetch/beacon must not reach the sink").toEqual([]);
    expect(sink.upgrades, "blocked WebSocket must not reach the sink").toEqual([]);
  } finally {
    await sink.close();
  }
});

test("@contract-origin B02 strict: worker and service-worker registration are blocked", async ({
  page,
}) => {
  test.skip(
    !strict,
    "requires FREENET_STRICT_CONTRACT_ORIGINS=1 (strict response policy rollout flag)",
  );
  await page.goto(contractOriginUrl!);
  const workerResult = await page.evaluate(
    () =>
      new Promise<string>((resolve) => {
        let worker: Worker;
        try {
          worker = new Worker("/probe-worker.js");
        } catch (err) {
          resolve(`blocked:${(err as Error).name}`);
          return;
        }
        worker.onerror = () => resolve("error");
        worker.onmessage = () => resolve("ran");
        worker.postMessage("ping");
        setTimeout(() => resolve("created"), 1_000);
      }),
  );
  expect(workerResult).toMatch(/^(blocked:|error)/);

  const swResult = await page.evaluate(async () => {
    if (!("serviceWorker" in navigator)) return "unsupported";
    try {
      await navigator.serviceWorker.register("/probe-worker.js");
      return "registered";
    } catch (err) {
      return `rejected:${(err as Error).name}`;
    }
  });
  if (swResult !== "unsupported") {
    expect(swResult).toMatch(/^rejected:/);
  } else {
    test.info().annotations.push({
      type: "engine-gap",
      description: "navigator.serviceWorker unavailable; skipped service-worker registration probe",
    });
  }
});

// ---------------------------------------------------------------------------
// B03 response headers / policy
// ---------------------------------------------------------------------------

test("@contract-origin B03 baseline headers: no wildcard CORS, nosniff, XFO and frame-ancestors on HTML and assets", async ({
  page,
}) => {
  const htmlResp = await page.goto(contractOriginUrl!);
  expect(htmlResp?.status()).toBe(200);
  assertBaselineHeaders(await htmlResp!.allHeaders());

  const assetUrl = new URL("/probe-worker.js", contractOriginUrl!).href;
  const [assetResp, assetStatus] = await Promise.all([
    page.waitForResponse((r) => r.url() === assetUrl),
    page.evaluate(async (url: string) => (await fetch(url)).status, assetUrl),
  ]);
  expect(assetStatus).toBe(200);
  assertBaselineHeaders(await assetResp.allHeaders());
});

test("@contract-origin B03 strict response policy headers on HTML and assets", async ({
  page,
}) => {
  test.skip(
    !strict,
    "requires FREENET_STRICT_CONTRACT_ORIGINS=1 (strict response policy rollout flag)",
  );
  const htmlResp = await page.goto(contractOriginUrl!);
  expect(htmlResp?.status()).toBe(200);
  assertStrictHeaders(await htmlResp!.allHeaders(), contractOriginUrl!, true);

  const assetUrl = new URL("/probe-worker.js", contractOriginUrl!).href;
  const [assetResp, assetStatus] = await Promise.all([
    page.waitForResponse((r) => r.url() === assetUrl),
    page.evaluate(async (url: string) => (await fetch(url)).status, assetUrl),
  ]);
  expect(assetStatus).toBe(200);
  assertStrictHeaders(await assetResp.allHeaders(), contractOriginUrl!, false);
});

// ---------------------------------------------------------------------------
// B04 browser permissions
// ---------------------------------------------------------------------------

test("@contract-origin B04 strict: Permissions-Policy denies camera and microphone where the engine reflects it", async ({
  page,
}) => {
  test.skip(
    !strict,
    "requires FREENET_STRICT_CONTRACT_ORIGINS=1 (strict response policy rollout flag)",
  );
  await page.goto(contractOriginUrl!);
  const engine = test.info().project.name;
  const result = await page.evaluate(async () => {
    const doc = document as unknown as {
      featurePolicy?: { allowsFeature(name: string): boolean };
      permissionsPolicy?: { allowsFeature(name: string): boolean };
    };
    const policy = doc.permissionsPolicy ?? doc.featurePolicy;
    if (policy && typeof policy.allowsFeature === "function") {
      return {
        kind: "allowsFeature",
        camera: policy.allowsFeature("camera"),
        microphone: policy.allowsFeature("microphone"),
      };
    }
    if (navigator.permissions && typeof navigator.permissions.query === "function") {
      try {
        const cam = await navigator.permissions.query({
          name: "camera" as PermissionName,
        });
        const mic = await navigator.permissions.query({
          name: "microphone" as PermissionName,
        });
        return { kind: "query", camera: cam.state, microphone: mic.state };
      } catch (err) {
        return { kind: "unsupported", error: String(err) };
      }
    }
    return { kind: "unsupported" };
  });

  if (result.kind === "unsupported") {
    test.skip(
      true,
      `engine gap: ${engine} exposes neither featurePolicy/permissionsPolicy nor camera/microphone permission queries`,
    );
    return;
  }
  if (result.kind === "allowsFeature") {
    expect(result.camera, `${engine} Permissions-Policy camera`).toBe(false);
    expect(result.microphone, `${engine} Permissions-Policy microphone`).toBe(false);
    return;
  }
  // query kind
  if (result.camera === "denied" && result.microphone === "denied") return;
  // Known engine gap: the query API exists but does not reflect Permissions-Policy
  // (Firefox/WebKit). Chromium must reflect it and fails here.
  if (engine !== "chromium") {
    test.skip(
      true,
      `engine gap: ${engine} navigator.permissions.query does not reflect Permissions-Policy denial (camera=${result.camera}, microphone=${result.microphone})`,
    );
    return;
  }
  expect(result.camera, "camera must be denied under Permissions-Policy").toBe(
    "denied",
  );
  expect(result.microphone, "microphone must be denied under Permissions-Policy").toBe(
    "denied",
  );
});

// ---------------------------------------------------------------------------
// W01 WebSocket Origin gate
// ---------------------------------------------------------------------------

test("@contract-origin W01 wrong Origin, wrong port, null and missing Origin are rejected; plain GET is not an upgrade", async () => {
  const u = new URL(contractOriginUrl!);
  const otherPort = Number(u.port) === 65535 ? 65534 : Number(u.port) + 1;
  const paths = [
    "/v1/contract/command?encodingProtocol=native",
    "/v2/contract/command?encodingProtocol=native",
  ];
  for (const path of paths) {
    // Control: a well-formed handshake with the exact contract Origin reaches
    // the upgrade, so the rejections below are the Origin gate and not a
    // malformed request.
    const control = await rawContractRequest(
      contractOriginUrl!,
      path,
      { Origin: u.origin },
      true,
    );
    expect(control.status, `exact-origin control ${path}`).toBe(101);

    const cases: Array<[string, Record<string, string>]> = [
      ["wrong origin", { Origin: "http://evil.example" }],
      ["wrong port", { Origin: `http://${u.hostname}:${otherPort}` }],
      ["null origin", { Origin: "null" }],
      ["missing origin", {}],
    ];
    for (const [name, headers] of cases) {
      const res = await rawContractRequest(contractOriginUrl!, path, headers, true);
      expect(res.status, `${name} ${path}`).not.toBe(101);
      expect(res.status ?? 0, `${name} ${path}`).toBeGreaterThanOrEqual(400);
      expect(res.status ?? 0, `${name} ${path}`).toBeLessThan(500);
    }

    const plain = await rawContractRequest(contractOriginUrl!, path, {}, false);
    expect(plain.status, `plain GET ${path}`).not.toBe(101);
    expect([400, 426], `plain GET ${path}`).toContain(plain.status);
  }
});

// ---------------------------------------------------------------------------
// R04 cross-site top-level navigation (strict middleware, opt-in once wired)
// ---------------------------------------------------------------------------

test("@contract-origin R04 strict cross-site top-level navigation does not render app code without confirmation", async ({
  page,
}) => {
  test.skip(
    !strict,
    "requires FREENET_STRICT_CONTRACT_ORIGINS=1 (strict top-level navigation policy rollout flag)",
  );
  await page.route("http://attacker.test/**", (route) =>
    route.fulfill({
      status: 200,
      contentType: "text/html",
      body: `<!doctype html><title>attacker</title><a id="go" href="${contractOriginUrl}">go</a>`,
    }),
  );
  await page.goto("http://attacker.test/");
  const navResponse = page
    .waitForResponse((r) => r.url().startsWith(contractOriginUrl!), {
      timeout: 5_000,
    })
    .catch(() => null);
  await page.locator("#go").click();
  await navResponse;
  await page.waitForTimeout(500);
  const titles = await page.locator("#title").allTextContents();
  expect(titles).not.toContain("Freenet shell fixture");
});

// ---------------------------------------------------------------------------
// W02 strict ticket issuance, single-use race and replay
// ---------------------------------------------------------------------------

const commandPaths = [
  "/v1/contract/command?encodingProtocol=native",
  "/v2/contract/command?encodingProtocol=native",
];

async function issueStrictTicket(): Promise<string> {
  const res = await nodeJsonPost("/v1/contract-security/tickets", {
    app: contractKeyA,
  });
  if (res.status === 404) {
    test.skip(
      true,
      "POST /v1/contract-security/tickets not implemented on this node (404)",
    );
  }
  if (res.status === 503) {
    test.skip(true, "ticket issuance unavailable on this node (503)");
  }
  expect([200, 201], `ticket issuance body: ${res.body}`).toContain(res.status);
  const ticket = ticketFromResponse(res.body);
  expect(ticket, `ticket response did not contain a ticket: ${res.body}`).not.toBe(
    "",
  );
  expect(ticket).toMatch(/^[A-Za-z0-9_-]{43}$/);
  return ticket;
}

test("@contract-origin W02 strict: loopback ticket endpoint issues a single-use ticket and Ready scopes reflect the fixture manifest", async ({
  page,
}) => {
  test.skip(
    !strict,
    "requires FREENET_STRICT_CONTRACT_ORIGINS=1 (strict WebSocket auth rollout flag)",
  );
  test.skip(
    !nodeOriginUrl || !contractKeyA,
    "requires FREENET_NODE_ORIGIN_URL and FREENET_CONTRACT_ORIGIN_KEY_A from the Rust harness",
  );
  const ticket = await issueStrictTicket();
  await page.goto(contractOriginUrl!);
  const [outcome] = await openAuthSockets(page, commandPaths[0], [ticket]);
  expect(
    outcome.outcome,
    `auth outcome close=${outcome.closeCode} msgs=${outcome.messages.join(",")}`,
  ).toBe("ready");
  const ready = outcome.ready!;
  expect(ready.type).toBe("ready");
  expect(ready.ticket).toBeUndefined();
  const ops = scopeOps(ready.scopes, contractKeyA!);
  expect(ops, `ready scopes: ${JSON.stringify(ready.scopes)}`).toContain(
    "contract.read",
  );
  expect(ops).toContain("contract.subscribe");
  expect(ops).toContain("contract.update");

  // A consumed ticket cannot be replayed on a fresh connection.
  const [replay] = await openAuthSockets(page, commandPaths[0], [ticket]);
  expect(replay.ready).toBeNull();
  expect(replay.outcome).toBe("closed");
  expect(replay.closeCode).toBe(1008);
});

test("@contract-origin W02 strict: racing two handshakes with one ticket reaches Ready exactly once", async ({
  page,
}) => {
  test.skip(
    !strict,
    "requires FREENET_STRICT_CONTRACT_ORIGINS=1 (strict WebSocket auth rollout flag)",
  );
  test.skip(
    !nodeOriginUrl || !contractKeyA,
    "requires FREENET_NODE_ORIGIN_URL and FREENET_CONTRACT_ORIGIN_KEY_A from the Rust harness",
  );
  await page.goto(contractOriginUrl!);
  for (const path of commandPaths) {
    const ticket = await issueStrictTicket();
    const outcomes = await openAuthSockets(page, path, [ticket, ticket]);
    const ready = outcomes.filter((o) => o.outcome === "ready");
    const rejected = outcomes.filter((o) => o.outcome !== "ready");
    expect(ready.length, `race outcomes for ${path}: ${JSON.stringify(outcomes)}`).toBe(
      1,
    );
    expect(rejected.length, `race outcomes for ${path}`).toBe(1);
    expect(rejected[0].outcome).toBe("closed");
    expect(rejected[0].closeCode).toBe(1008);

    // The winning ticket stays spent after Ready.
    const [again] = await openAuthSockets(page, path, [ticket]);
    expect(again.ready).toBeNull();
    expect(again.outcome).toBe("closed");
    expect(again.closeCode).toBe(1008);
  }
});

test("@contract-origin W01/W02 strict: pre-auth binary and command frames are closed without Ready", async ({
  page,
}) => {
  test.skip(
    !strict,
    "requires FREENET_STRICT_CONTRACT_ORIGINS=1 (strict WebSocket auth rollout flag)",
  );
  await page.goto(contractOriginUrl!);
  for (const path of commandPaths) {
    for (const kind of ["binary", "command"] as const) {
      const probe = await preAuthFrameProbe(page, path, kind);
      expect(probe.ready, `pre-auth ${kind} on ${path}`).toBeNull();
      expect(probe.outcome, `pre-auth ${kind} on ${path}`).toBe("closed");
      expect(
        probe.closeCode,
        `pre-auth ${kind} on ${path} close code`,
      ).toBeGreaterThanOrEqual(1000);
      expect([1002, 1008]).toContain(probe.closeCode);
    }
  }
});

// ---------------------------------------------------------------------------
// W03/W04 Permission Center (node-authored UI on the node origin)
// ---------------------------------------------------------------------------

test("@contract-origin W03 strict: Permission Center lists the contract app and its revoke control works with a nonce", async ({
  page,
}) => {
  test.skip(
    !strict,
    "requires FREENET_STRICT_CONTRACT_ORIGINS=1 (strict Permission Center rollout flag)",
  );
  test.skip(
    !nodeOriginUrl || !contractKeyA,
    "requires FREENET_NODE_ORIGIN_URL and FREENET_CONTRACT_ORIGIN_KEY_A from the Rust harness",
  );
  const resp = await page.goto(
    new URL("/permission/contract-origins", nodeOriginUrl!).href,
  );
  const status = resp?.status() ?? 0;
  if (status === 404) {
    test.skip(
      true,
      "GET /permission/contract-origins not implemented on this node (404)",
    );
    return;
  }
  if (status === 503) {
    test.skip(true, "Permission Center unavailable on this node (503)");
    return;
  }
  expect(status, "Permission Center page status").toBe(200);
  const html = await page.content();
  const text = await page.locator("body").innerText();
  const label = new URL(contractOriginUrl!).hostname.split(".")[0];
  expect(
    text.includes(contractKeyA!) ||
      html.includes(contractKeyA!) ||
      text.includes(label) ||
      html.includes(label),
    `Permission Center should show the contract key or origin label (${contractKeyA})`,
  ).toBe(true);

  const formInfo = await page.evaluate(() => {
    const forms = Array.from(document.querySelectorAll("form"));
    for (const form of forms) {
      const action = form.getAttribute("action") ?? "";
      if (!/revoke/i.test(action) && !/revoke/i.test(form.textContent ?? "")) {
        continue;
      }
      const fields: Record<string, string> = {};
      for (const el of Array.from(
        form.querySelectorAll("input[name], button[name]"),
      )) {
        const input = el as HTMLInputElement;
        if (input.name) fields[input.name] = input.value ?? "";
      }
      return {
        action: form.action || action,
        method: (form.method || "post").toUpperCase(),
        fields,
      };
    }
    return null;
  });

  if (formInfo) {
    expect(
      formInfo.method,
      "revoke form must not perform a state change on GET",
    ).toBe("POST");
    const result = await page.evaluate(
      async ({
        action,
        fields,
      }: {
        action: string;
        fields: Record<string, string>;
      }) => {
        const res = await fetch(action, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams(fields),
          credentials: "same-origin",
        });
        return { status: res.status, ok: res.ok };
      },
      { action: formInfo.action, fields: formInfo.fields },
    );
    expect(
      result.status,
      `revoke same-origin POST with nonce/fields ${JSON.stringify(
        Object.keys(formInfo.fields),
      )}`,
    ).toBeLessThan(400);
    expect(result.ok).toBe(true);
  } else {
    const revokeControl = page
      .locator("button, input[type=submit], a")
      .filter({ hasText: /revoke/i })
      .first();
    if ((await revokeControl.count()) === 0) {
      expect(
        formInfo,
        "Permission Center should expose a revoke form or control",
      ).not.toBeNull();
      return;
    }
    const nodeOrigin = new URL(nodeOriginUrl!).origin;
    const [response] = await Promise.all([
      page
        .waitForResponse(
          (r) =>
            r.request().method() === "POST" && r.url().startsWith(nodeOrigin),
          { timeout: 5_000 },
        )
        .catch(() => null),
      revokeControl.click(),
    ]);
    expect(response, "revoke control should POST to the node origin").not.toBeNull();
    expect(response!.status()).toBeLessThan(400);
  }
});
