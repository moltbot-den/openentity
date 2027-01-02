// The one Lambda: HTTP from CloudFront (site plus /v1 registry) and the per-minute cron from EventBridge Scheduler.
import { GetParameterCommand, SSMClient } from "@aws-sdk/client-ssm";
import { createHash, timingSafeEqual } from "node:crypto";
import { Hono } from "hono";
import { handle } from "hono/aws-lambda";
import { s3Blobs } from "../../registry/src/blob.ts";
import { type Db, dataApiDb } from "../../registry/src/db.ts";
import type { Env } from "../../registry/src/env.ts";
import { accreditObserver, incorporate, app as registry, scheduled, socialTick, videoRun } from "../../registry/src/index.ts";
import { backfillObjects } from "../../registry/src/log.ts";
import { logged } from "../../registry/src/reqlog.ts";
import { createSite, fsAssets } from "../../site/server/index.ts";
import { createMcp } from "../../mcp/src/index.ts";

const e = process.env;
type Handle = (req: Request) => Promise<Response>;
type Ready = { env: Env; site: Handle; mcp: Handle; hub: Handle; verify: string };
let ready: Promise<Ready> | undefined;

/** Load stack only (LOAD_TIMING): one log line per database call, for CloudWatch Logs Insights. */
function timed(db: Db): Db {
  if (!e.LOAD_TIMING) return db;
  const t = <T>(m: "all" | "first" | "run") => async (sql: string, p?: unknown[]) => {
    const s = performance.now();
    try { return await (db[m] as any)(sql, p) as T; } finally { console.log(JSON.stringify({ db_ms: Math.round(performance.now() - s), q: sql.slice(0, 40).replace(/\s+/g, " ") })); }
  };
  return { ...db, all: t("all"), first: t("first"), run: t("run") };
}
async function init(): Promise<Ready> {
  const res = await new SSMClient({}).send(new GetParameterCommand({ Name: e.APP_PARAM, WithDecryption: true }));
  const s = JSON.parse(res.Parameter!.Value!);
  const env: Env = {
    db: timed(dataApiDb({ resourceArn: e.DB_CLUSTER_ARN!, secretArn: e.DB_SECRET_ARN!, database: e.DB_NAME! })),
    log: s3Blobs(e.LOG_BUCKET!),
    snapshots: e.SNAPSHOT_BUCKET ? s3Blobs(e.SNAPSHOT_BUCKET) : undefined,
    IP_DAILY_LIMIT: e.IP_DAILY_LIMIT,
    WRITE_PER_MINUTE: e.WRITE_PER_MINUTE,
    STAMP_BITS: e.STAMP_BITS!,
    REGISTRY_HOST: e.REGISTRY_HOST!,
    BASE_RPC_URL: e.BASE_RPC_URL!,
    EVM_RPC_URLS: e.EVM_RPC_URLS,
    REGISTRY_KEY_JWK: s.REGISTRY_KEY_JWK,
    CUSTODY_KEY: s.CUSTODY_KEY,
    HASH_SALT: s.HASH_SALT,
    TURNSTILE_SECRET: s.TURNSTILE_SECRET,
    CIO_SITE_ID: s.CIO_SITE_ID,
    CIO_API_KEY: s.CIO_API_KEY,
    CIO_APP_API_KEY: s.CIO_APP_API_KEY,
    CIO_BROADCAST_ID: s.CIO_BROADCAST_ID,
    META_TOKEN: s.META_TOKEN,
    META_PAGE_ID: s.META_PAGE_ID,
    META_IG_USER_ID: s.META_IG_USER_ID,
    BUFFER_API_KEY: s.BUFFER_API_KEY,
    ZERNIO_API_KEY: s.ZERNIO_API_KEY,
    VIDEO_POSTING: s.VIDEO_POSTING,
    BLUESKY_HANDLE: s.BLUESKY_HANDLE,
    BLUESKY_APP_PASSWORD: s.BLUESKY_APP_PASSWORD,
  };
  const reg = (req: Request) => Promise.resolve(registry.fetch(req, env));
  // The MCP door runs in-process and mints stamps on the caller's behalf, so a stamp would only cost this Lambda
  // (about 15 s at 20 bits). It runs at 0 bits; per-IP limits still apply (spec 10.4, PRD 7.6).
  const mcpReg = (req: Request) => Promise.resolve(registry.fetch(req, { ...env, STAMP_BITS: "0" }));
  const site = createSite({
    registry: reg,
    asset: fsAssets(new URL("./dist", import.meta.url).pathname),
    vars: { TURNSTILE_SITE_KEY: e.TURNSTILE_SITE_KEY, CF_ANALYTICS_TOKEN: e.CF_ANALYTICS_TOKEN },
  });
  // oeis.dev: the developer hub's static build, with no registry of its own (see hubRoute).
  const hub = createSite({ registry: () => Promise.resolve(new Response(null, { status: 404 })), asset: fsAssets(new URL("./dist-dev", import.meta.url).pathname), vars: {} });
  return { env, site, mcp: createMcp({ registry: mcpReg, site }), hub, verify: e.ORIGIN_VERIFY! };
}
const boot = () => (ready ??= init().catch((err) => ((ready = undefined), Promise.reject(err))));

// A Lambda timeout reaches the caller as CloudFront's HTML 504, which breaks agent loops that parse JSON.
// Answer first, as JSON, a few seconds before the 30 s limit. A retried write that already landed gets the registry's 409.
/** Constant-time comparison of the origin header with the secret (hashing first equalizes the lengths). */
export function sameSecret(given: string, secret: string): boolean {
  const h = (v: string) => createHash("sha256").update(v).digest();
  return timingSafeEqual(h(given), h(secret));
}

export function withDeadline(work: Promise<Response>, ms = 26_000): Promise<Response> {
  let timer: NodeJS.Timeout;
  const late = new Promise<Response>((r) => {
    timer = setTimeout(() => r(Response.json({ error: "timeout", message: "no answer in time; retry with a new stamp" }, { status: 503, headers: { "retry-after": "2" } })), ms);
  });
  return Promise.race([work, late]).finally(() => clearTimeout(timer));
}

export const HUB_HOST = "oeis.dev";
/**
 * oeis.dev serves only the hub's pages. The standard's API and well-known files live on openentity.org, the only domain
 * the standard emits (CLAUDE.md "Domains"), so those paths redirect there instead of answering from a second origin.
 */
export function hubRoute(url: URL, registryHost: string): URL | null {
  return /^\/((v1|\.well-known)(\/|$)|(skill\.md|llms\.txt)$)/.test(url.pathname) ? new URL(url.pathname + url.search, `https://${registryHost}`) : null;
}

const http = new Hono().all("*", (c) => {
  const door = { mcp: "mcp", dev: "hub" }[c.req.header("x-oe-site") ?? ""] ?? "site";
  return logged(door, c.req.raw, () => withDeadline(route(c.req.raw, c.req.header.bind(c.req))));
});
async function route(raw: Request, header: (k: string) => string | undefined): Promise<Response> {
  const { site, mcp, hub, verify } = await boot();
  // Only CloudFront knows this header, so the raw function URL is not a way around the edge.
  if (!verify || !sameSecret(header("x-origin-verify") ?? "", verify)) return new Response("forbidden", { status: 403 });
  // The mcp.openentity.org distribution adds this header at the origin; CloudFront does not forward the viewer Host.
  if (header("x-oe-site") === "mcp") return mcp(raw);
  const url = new URL(raw.url);
  url.protocol = "https:";
  // The oeis.dev distribution adds x-oe-site: dev the same way.
  if (header("x-oe-site") === "dev") {
    url.host = HUB_HOST;
    const away = hubRoute(url, e.REGISTRY_HOST!);
    return away ? Response.redirect(away, 301) : hub(new Request(url, raw));
  }
  url.host = e.REGISTRY_HOST!;
  return site(new Request(url, raw));
}
const onHttp = handle(http);

export const handler = async (event: any, context: any) => {
  if (event?.source === "openentity.job") {
    // One-off, by `aws lambda invoke`: write objects/<date>.jsonl for every past day that lacks one (idempotent).
    if (event.job === "accredit-observer") return accreditObserver((await boot()).env, String(event.did)); // the steward approved this applicant (spec 8.4)
    return event.job === "backfill-objects" ? backfillObjects((await boot()).env, new Date(Date.now() - 86400_000).toISOString().slice(0, 10)) : undefined;
  }
  if (event?.source !== "openentity.cron") return onHttp(event, context);
  const { env } = await boot();
  // Leaves every minute; stats, snapshot, accreditation and cleanup every tenth minute; social posts at minute 5 of each ten.
  const m = new Date(event.time).getUTCMinutes() % 10;
  await (m === 0 ? scheduled(env) : m === 5 ? Promise.all([incorporate(env), socialTick(env), videoRun(env)]) : incorporate(env));
};
