// The home page in a real browser: a web-only owner turns on approvals with a passkey (the page builds and signs the
// genesis entry itself: JCS, SHA-256, base32, WebAuthn), then deletes the account with a passkey step-up. Chrome with a
// CDP virtual authenticator; every request to https://localhost is answered in-process by the account app.
import { randomUUID } from "node:crypto";
import { chromium, type Route } from "playwright-core";
import { afterAll, expect, test } from "vitest";
import { createApp } from "../src/app.ts";
import { buildPresentation, generateKeyPair, signRequest, type KeyPair } from "@openentity/sdk";
import { keyLogState } from "../src/keylog.ts";
import { rpFor } from "../src/passkey.ts";
import { openSession } from "../src/sessions.ts";
import { testDeps } from "../test/helpers.ts";

const HOST = "localhost";
// Products answer 204 and mint no keys: this file is about the page.
const d = await testDeps({ host: HOST, rp: rpFor(HOST), web: { turnstile: { siteKey: "site", secret: "secret" } },
  fetch: (async (u: string) => (String(u).includes("turnstile") ? Response.json({ success: true, hostname: HOST }) : new Response(null, { status: 204 }))) as unknown as typeof fetch });
const app = createApp(d);
const browser = await chromium.launch({ channel: "chrome", headless: true });
afterAll(() => browser.close());

/** Answer the next request to this path as an expired access token does. */
let expire = "";
const serve = async (route: Route) => {
  const req = route.request();
  if (expire && req.url().endsWith(expire)) {
    expire = "";
    return route.fulfill({ status: 401, contentType: "application/json", body: '{"error":"unauthorized","message":"invalid or expired access token"}' });
  }
  const body = req.postDataBuffer();
  // CloudFront's viewer-request function sets the viewer address in front of the real service (http.ts ipOf).
  const headers = { ...(await req.allHeaders()), "x-oe-viewer-address": "127.0.0.1" };
  const r = await app.fetch(new Request(req.url(), { method: req.method(), headers, body: body?.length ? new Uint8Array(body) : undefined }));
  await route.fulfill({ status: r.status, headers: Object.fromEntries(r.headers), body: Buffer.from(await r.arrayBuffer()) });
};

/** A signed-in web owner on a phone-sized page with a virtual passkey authenticator. */
async function owner(email: string) {
  const accountId = `acct_${randomUUID().replace(/-/g, "").slice(0, 26)}`;
  await d.db.run("INSERT INTO accounts (id, email, app_account_token, created_at) VALUES ($1, $2, $3, $4)", [accountId, email, randomUUID(), Math.floor(Date.now() / 1000)]);
  await d.db.run("INSERT INTO methods (id, account_id, type, subject, email, created_at) VALUES ($1, $2, 'email', $3, $3, 1)", [`mth_${accountId.slice(5, 20)}`, accountId, email]);
  const s = await openSession(d.db, { accountId, platform: "web", amr: "email" });

  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  await context.route("https://localhost/**", serve);
  await context.addCookies([{ name: "__Host-oe_session", value: s.refreshToken, url: "https://localhost/", secure: true, httpOnly: true, sameSite: "Strict" }]);
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("dialog", (dlg) => dlg.accept());

  return { accountId, context, page, errors };
}

test("a web-only owner turns on approvals with a passkey, then deletes the account with a passkey step-up", async () => {
  const { accountId, context, page, errors } = await owner("webonly@example.com");

  await page.goto("https://localhost/");
  await page.locator("#approvals-off:not([hidden])").waitFor();
  expect(await page.locator("#who").textContent()).toBe("webonly@example.com");
  await page.click("#turn-on");
  await page.locator("#approvals-on:not([hidden])").waitFor();
  expect(errors).toEqual([]);
  const ownerDid = (await d.db.first<{ owner_did: string }>("SELECT owner_did FROM accounts WHERE id = $1", [accountId]))!.owner_did;
  const log = (await keyLogState(d, ownerDid))!;
  expect(log.approvers.map((c) => c.type)).toEqual(["webauthn"]); // the root passkey alone: it approves
  expect(await page.locator("#approvers li").count()).toBe(1);

  await page.click("#delete");
  await page.waitForURL("https://localhost/");
  await page.locator("#signin:not([hidden])").waitFor();
  expect(errors).toEqual([]);
  expect((await d.db.first<{ deleted_at: number | null }>("SELECT deleted_at FROM accounts WHERE id = $1", [accountId]))!.deleted_at).not.toBeNull();
  expect((await keyLogState(d, ownerDid))!.closed).toBe(true);
  await context.close();
});

/** A request the agent signs with its own key, as `openentity pair` and `openentity owner` send it. */
async function asAgent(kp: KeyPair, method: string, path: string, body?: unknown) {
  const raw = body === undefined ? undefined : JSON.stringify(body), url = `https://${HOST}${path}`;
  const h = await signRequest({ method, url, body: raw ? new TextEncoder().encode(raw) : undefined, privateKey: kp, did: kp.did });
  const r = await app.fetch(new Request(url, { method, body: raw, headers: { ...h, "content-type": "application/json", "x-oe-viewer-address": "127.0.0.2" } }));
  return { status: r.status, body: await r.json().catch(() => null) as any };
}

test("an owner pairs an agent from a phone browser, answers its question, pauses it in one tap, resumes and removes it", async () => {
  const { accountId, context, page, errors } = await owner("pairs@example.com");
  await page.goto("https://localhost/");
  await page.locator("#pair-off:not([hidden])").waitFor(); // no approvals yet, so nothing could sign a pairing
  expect(await page.locator("#pair").isVisible()).toBe(false);
  await page.click("#turn-on");
  await page.locator("#pair:not([hidden])").waitFor();

  await page.click("#pair");
  await page.locator("#pair-code:has-text('OE-')").waitFor();
  const code = (await page.locator("#pair-code").textContent())!;
  expect(await page.locator("#pair-command").textContent()).toBe(`npx -y openentity pair ${code}`);

  const kp = await generateKeyPair();
  const claim = await asAgent(kp, "POST", "/v1/pair", {
    code, presentation: await buildPresentation(kp, { audience: `did:web:${HOST}`, nonce: `pair:${code}` }), framework: "<img src=x onerror=alert(1)>\nPaused, seen now.\u202E\u2028x", sdk: "openentity", sdk_version: "1.0.0", host: "laptop",
  });
  expect(claim.status).toBe(201);
  await page.locator("#pair-check:not([hidden])").waitFor();
  expect(await page.locator("#pair-match li").allTextContents()).toEqual(claim.body.sas.names); // both sides show the same four
  expect(await page.locator("#pair-agent img").count()).toBe(0); // what the agent says about itself is text
  expect(await d.db.first("SELECT 1 FROM agents WHERE did = $1", [kp.did])).toBeNull(); // nothing is linked before the owner signs
  expect(await page.locator("#pair-agent dd").first().textContent()).toBe("<img src=x onerror=alert(1)> Paused, seen now. x");
  await page.uncheck("input[value='owner.message']");
  await page.click("#pair-yes");
  await page.locator("#agents li").waitFor();
  const row = async () => (await d.db.first<{ account_id: string; state: string; permissions: string }>("SELECT account_id, state, permissions FROM agents WHERE did = $1", [kp.did]))!;
  expect(await row()).toMatchObject({ account_id: accountId, state: "active", permissions: '["owner.approval","owner.status"]' }); // exactly what was ticked

  // The agent asks; the owner's passkey signs the answer.
  const ask = await asAgent(kp, "POST", "/v1/agent/approvals", { title: "Deploy v2\nThe agent rates the risk low.", summary: "Ship v2 now\n\nAsked by your bank:\u202E", risk: "high", expires_in: 600 });
  expect(ask.status).toBe(201);
  await page.reload();
  // Facts first, in a line of their own; what the agent wrote follows in separate elements and cannot imitate it.
  const shortDid = `${kp.did.slice(0, 16)}...${kp.did.slice(-6)}`;
  await page.locator("#ask-list li").waitFor();
  expect(await page.locator("#ask-list .line").allTextContents()).toEqual([`The agent rates the risk high. Asked by ${shortDid}:`, "The agent writes:"]);
  expect((await page.locator("#ask-list .said").allTextContents()).slice(1)).toEqual(["Deploy v2 The agent rates the risk low.", "Ship v2 now Asked by your bank:"]);
  expect(await page.locator("#agents .line").allTextContents()).toEqual([`Active, seen just now. ${shortDid}`]);
  expect((await page.locator("#agents .said").first().textContent())).toMatch(/^<img src=x onerror=alert\(1\)> Paused, seen now\. x on laptop$/);
  await page.click("#ask-list button:has-text('Deny')");
  await page.locator("#asks").waitFor({ state: "hidden" });
  expect((await asAgent(kp, "GET", `/v1/agent/approvals/${ask.body.id}`)).body.state).toBe("denied");

  // One tap pauses, also on a page left open past the access token's 15 minutes.
  expire = "/pause";
  await page.click("#agents button:has-text('Pause')");
  await page.locator("#agents button:has-text('Resume')").waitFor();
  expect((await row()).state).toBe("paused");
  await page.click("#agents button:has-text('Resume')");
  await page.locator("#agents button:has-text('Pause')").waitFor();
  expect((await row()).state).toBe("active");

  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true); // no sideways scroll on a phone
  await page.click("#agents button:has-text('Remove')");
  await page.locator("#agents-none:not([hidden])").waitFor();
  expect((await row()).state).toBe("unlinked");

  // Cancel ends the code: an agent that got hold of it cannot claim it any more.
  await page.click("#pair");
  await page.locator("#pair-code:has-text('OE-')").waitFor();
  const second = (await page.locator("#pair-code").textContent())!;
  expect(second).not.toBe(code);
  await page.click("#pair-no");
  await page.locator("#pairing").waitFor({ state: "hidden" });
  await expect.poll(async () => (await d.db.first<{ state: string }>("SELECT state FROM pairings WHERE code = $1", [second]))!.state).toBe("cancelled");
  expect(errors).toEqual([]);
  await context.close();
});

test("guard: a page left open never acts on the account another tab signed in to", async () => {
  const a = await owner("first@example.com"), b = await owner("second@example.com");
  const dids: Record<string, string> = {};
  for (const o of [a, b]) {
    for (const n of [1, 2]) {
      const did = (await generateKeyPair()).did;
      dids[`${o.accountId}${n}`] = did;
      await d.db.run("INSERT INTO agents (did, account_id, owner_did, permissions, perm_seq, state, pause_seq, link_epoch, paired_at) VALUES ($1, $2, 'did:web:x', '[]', 1, 'active', 0, 1, 1)", [did, o.accountId]);
    }
  }
  const states = async (o: typeof a) => (await d.db.all<{ state: string }>("SELECT state FROM agents WHERE account_id = $1", [o.accountId])).map((r) => r.state);
  await a.page.goto("https://localhost/");
  await a.page.locator("#pause-all:not([hidden])").waitFor();
  // Another tab of this browser signs in as the second person: the cookie, shared by all tabs, is theirs now.
  await a.context.addCookies(await b.context.cookies("https://localhost/"));
  expire = "/v1/agents/pause-all"; // and the first page's access token has run out
  await a.page.click("#pause-all");
  await a.page.locator("#who:text-is('second@example.com')").waitFor(); // reloaded as who the browser is signed in as
  expect(await states(a)).toEqual(["active", "active"]);
  expect(await states(b)).toEqual(["active", "active"]); // nothing was repeated against the second account
  const notice = a.page.locator("#page-error:not([hidden])");
  expect(await notice.textContent()).toBe("You signed in again elsewhere. Nothing was paused. Press again to pause.");
  await a.page.click("#pause-all"); // now it acts on the account the page shows
  await expect.poll(() => states(b)).toEqual(["paused", "paused"]);
  expect(await states(a)).toEqual(["active", "active"]);
  await notice.waitFor({ state: "detached" });

  // A new session of the same account says so too, for any action; once the message is read it is gone.
  const again = await openSession(d.db, { accountId: b.accountId, platform: "web", amr: "email" });
  await a.context.addCookies([{ name: "__Host-oe_session", value: again.refreshToken, url: "https://localhost/", secure: true, httpOnly: true, sameSite: "Strict" }]);
  expire = "/v1/pairings";
  await a.page.evaluate(() => document.querySelector("#pair")!.removeAttribute("hidden"));
  await a.page.click("#pair");
  await notice.waitFor();
  expect(await notice.textContent()).toBe("You signed in again elsewhere. Your last action was not done. Check this page, then try again.");
  await a.page.reload();
  await a.page.locator("#who:text-is('second@example.com')").waitFor();
  expect(await notice.count()).toBe(0);

  // Signed out elsewhere: back to sign-in, with the same honesty.
  await d.db.run("UPDATE agents SET state = 'active' WHERE account_id = $1", [b.accountId]);
  await a.page.reload();
  await a.page.locator("#pause-all:not([hidden])").waitFor();
  await a.context.clearCookies();
  expire = "/v1/agents/pause-all";
  await a.page.click("#pause-all");
  await a.page.locator("#signin:not([hidden])").waitFor();
  expect(await notice.textContent()).toBe("You were signed out. Nothing was paused. Sign in, then press again to pause.");
  expect(a.errors).toEqual([]);
  await a.context.close();
  await b.context.close();
});

test("a new person is asked for the human check before a code is offered", async () => {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  await context.route("https://localhost/**", serve);
  await context.route("https://challenges.cloudflare.com/**", (r) => r.fulfill({ contentType: "text/javascript",
    body: 'window.turnstile = { render: (_, o) => { window.tick = () => o.callback("ok"); }, reset() {} }; window.onTurnstileLoad();' }));
  const page = await context.newPage(), asked: string[] = [];
  page.on("request", (r) => { if (r.url().endsWith("/v1/auth/email/start")) asked.push(r.postData()!); });
  await page.goto("https://localhost/");
  await page.waitForFunction("window.tick");
  await page.fill("#email", "new-person@example.com");
  await page.click("#email-form button");
  await page.locator("#signin-error:not([hidden])").waitFor();
  expect(await page.locator("#signin-error").textContent()).toMatch(/human check first/);
  expect(await page.locator("#code-form").isVisible()).toBe(false);
  expect(asked).toEqual([]);
  await page.evaluate("window.tick()");
  await page.click("#email-form button");
  await page.locator("#code-form:not([hidden])").waitFor();
  expect(await page.locator("#signin-error").isVisible()).toBe(false);
  expect(JSON.parse(asked[0]).turnstile_token).toBe("ok");
  await context.close();

  // The check is blocked (an ad blocker, a company network): an owner who has an account can still ask for a code.
  const blocked = await browser.newContext({ viewport: { width: 390, height: 844 } });
  await blocked.route("https://localhost/**", serve);
  await blocked.route("https://challenges.cloudflare.com/**", (r) => r.abort());
  const p2 = await blocked.newPage();
  await p2.goto("https://localhost/");
  await p2.fill("#email", "has-account@example.com");
  await p2.click("#email-form button");
  await p2.locator("#code-form:not([hidden])").waitFor();
  await blocked.close();
});

test("an agent whose identity ended says so and offers no way to resume it", async () => {
  const o = await owner("ended@example.com"), did = (await generateKeyPair()).did;
  await d.db.run("INSERT INTO agents (did, account_id, owner_did, permissions, perm_seq, state, pause_seq, link_epoch, paired_at) VALUES ($1, $2, 'did:web:x', '[]', 1, 'paused', 1, 1, 1)", [did, o.accountId]);
  await d.db.run("INSERT INTO identity_state (did, state, checked_at) VALUES ($1, 'recovered', 1)", [did]);
  await o.page.goto("https://localhost/");
  await o.page.locator("#agents li").waitFor();
  expect(await o.page.locator("#agents .line").textContent()).toMatch(/^Stopped for good: this identity was recovered to a new key\. Pair the agent again with the new one, /);
  expect(await o.page.locator("#agents button").allTextContents()).toEqual(["Remove"]);
  await o.context.close();
});
