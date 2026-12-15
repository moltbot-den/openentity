// The local Open Entity MCP server (stdio, src/stdio.ts): pairing and the owner channel for the agent whose key the openentity
// CLI keeps in ~/.openentity (OPENENTITY_HOME). Claude Code: `claude mcp add openentity -- npx -y @openentity/mcp`;
// `openentity pair --openclaw` registers it for OpenClaw. The remote server (src/index.ts) is stateless and holds no key.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { DEFAULT_REGISTRY, Owner, wagExchange, wagToken, type KeyPair } from "@openentity/sdk";
import { z } from "zod";
import { ACCOUNT, pairCmd } from "../../cli/src/pair.ts";
import { loadEntity } from "../../cli/src/store.ts";
import { registerCommerceTools } from "./commerce.ts";
import pkg from "../package.json";

const text = (o: unknown, isError = false) => ({
  content: [{ type: "text" as const, text: typeof o === "string" ? o : JSON.stringify(o, null, 2) }],
  ...(isError ? { isError } : {}),
});
const failed = (e: any) => text(e?.code && typeof e.code === "string" ? `${e.code}: ${e.message}` : String(e?.message ?? e), true);

export function localServer(o: { account?: string } = {}): McpServer {
  const account = o.account ?? process.env.OPENENTITY_ACCOUNT ?? ACCOUNT;
  const server = new McpServer({ name: "openentity", version: pkg.version });
  /** One call signed with the current entity's key. */
  async function withKey<T>(fn: (kp: KeyPair) => Promise<T>, done: (r: T) => unknown) {
    let kp: KeyPair;
    try {
      kp = (await loadEntity({})).kp;
    } catch {
      return text("This agent has no Open Entity key here yet: call openentity_pair with the code from your owner's OpenEntity app.", true);
    }
    return fn(kp).then((r) => text(done(r)), failed);
  }
  /** One owner-channel call signed with the current entity's key. */
  const withOwner = <T>(fn: (o: Owner) => Promise<T>, done: (r: T) => unknown) => withKey((kp) => fn(new Owner(kp, { account })), done);

  // One pairing at a time. The first call returns the match items (the owner compares them); the second waits for the owner.
  let pending: { code: string; result: Promise<unknown>; settled: boolean } | undefined;
  server.registerTool(
    "openentity_pair",
    {
      description:
        "Pair this agent with its owner's OpenEntity app. Call with the code the app shows (OE-XXXX-XXXX): it adopts an identity first if there is none (that signs the Open Entity Declaration) and returns four match items. Show them to your owner, who confirms in the app; then call again with wait=true until it reports the result.",
      inputSchema: {
        code: z.string().max(20).optional().describe("The pairing code from the owner's app, OE-XXXX-XXXX"),
        wait: z.boolean().optional().describe("true: wait (up to 50 seconds per call) for the owner to confirm the pairing started before"),
      },
    },
    async ({ code, wait }) => {
      if (code && (!pending || pending.settled)) {
        const lines: string[] = [];
        let shown!: () => void;
        const matchShown = new Promise<void>((ok) => (shown = ok));
        const framework = (server.server.getClientVersion()?.name ?? "mcp").slice(0, 64);
        const p = { code, settled: false, result: undefined as unknown as Promise<unknown> };
        p.result = pairCmd({
          args: [code],
          v: { account, framework, sdk: "@openentity/mcp", sdk_version: pkg.version },
          say: (line) => {
            lines.push(line);
            if (line.startsWith("Match:")) shown();
          },
        }).finally(() => (p.settled = true));
        p.result.catch(() => {}); // read by the wait call; never an unhandled rejection
        pending = p;
        const first = await Promise.race([matchShown.then(() => "match"), p.result.then(() => "done", () => "failed")]);
        if (first === "failed") return p.result.then(() => text("unreachable"), failed);
        return text(`${lines.join("\n")}\n\nTell your owner these four items. Once they confirm in the OpenEntity app, call openentity_pair with wait=true.`);
      }
      if (!pending) return text("Start with openentity_pair code=OE-XXXX-XXXX (the code your owner's OpenEntity app shows).", true);
      if (code && !wait) return text(`A pairing for ${pending.code} is still waiting for the owner; call openentity_pair with wait=true.`, true);
      const timeout = new Promise<"waiting">((ok) => setTimeout(() => ok("waiting"), 50_000).unref?.());
      const r = await Promise.race([pending.result.then((x) => ({ x }), (e) => ({ e })), timeout]);
      if (r === "waiting") return text("Still waiting for the owner to confirm in the OpenEntity app. Call openentity_pair with wait=true again.");
      if ("e" in r) return failed(r.e);
      const { json } = r.x as { json: { credentials: unknown[] } };
      return text({
        ...json,
        ...(json.credentials.length ? { warning: "SECRET: these product keys are shown once. Put each where put_it_in says; never paste them into chat or share them." } : {}),
        next: "Use owner_message, owner_status, owner_inbox and owner_ask_approval.",
      });
    },
  );

  server.registerTool(
    "owner_message",
    { description: "Message your owner in the OpenEntity app (at most 4096 bytes; 60 an hour).", inputSchema: { text: z.string().min(1).max(4096) } },
    ({ text: t }) => withOwner((o) => o.message(t), (r) => `sent (${r.id})`),
  );

  server.registerTool(
    "owner_status",
    {
      description: "Report what you are doing; your owner's app shows it live.",
      inputSchema: {
        state: z.enum(["running", "idle", "blocked", "error", "done"]),
        summary: z.string().max(200).describe("One line: what you are doing or why you stopped"),
        progress: z.number().min(0).max(1).optional().describe("0 to 1, when you know it"),
      },
    },
    (s) => withOwner((o) => o.status(s), () => `status: ${s.state}`),
  );

  server.registerTool(
    "owner_inbox",
    {
      description: "Read what your owner sent: messages, commands (checkup, fix, pause, resume), approval results and permission changes. Returned items are acknowledged. At most once every 15 seconds.",
      inputSchema: {},
    },
    () => withOwner((o) => o.inbox(), (r) => (r.items.length ? r : "nothing new")),
  );

  server.registerTool(
    "owner_ask_approval",
    {
      description:
        "Ask your owner to approve something before you do it. The app labels it \"Written by the agent\"; no product accepts it as its own approval. The decision arrives in owner_inbox as approval.result, or pass wait=true to wait for it.",
      inputSchema: {
        title: z.string().min(1).max(120),
        summary: z.string().min(1).max(2000).describe("What you will do and why, in plain words"),
        risk: z.enum(["low", "medium", "high"]),
        expires_in: z.number().int().min(60).max(600).default(600).describe("Seconds the owner has to decide"),
        wait: z.boolean().default(false),
      },
    },
    (a) => withOwner((o) => o.askApproval({ title: a.title, summary: a.summary, risk: a.risk, expiresIn: a.expires_in }, { wait: a.wait }), (r) => r),
  );

  // Workload Authorization Grants (spec/wag-profile.md; the IETF Internet-Draft draft-carleton-workload-authz-grant by Paul Carleton,
  // Nick Steele, Aaron Parecki, Arndt Schwenkschuster and Brian Campbell, not written by Open Entity). The key signs the request to the
  // OpenEntity Account only; the service being signed in to sees a grant and nothing else.
  server.registerTool(
    "wag_token",
    {
      description:
        "Get a Workload Authorization Grant for yourself from the OpenEntity Account: one signed request. The grant names you, is good for 5 minutes at one authorization server (`audience`, its issuer URL) and is a bearer token: hand it only to that server's token endpoint. Most of the time you want wag_exchange instead.",
      inputSchema: {
        audience: z.string().min(1).max(512).describe("The relying authorization server's issuer URL (https)"),
        scope: z.string().max(512).optional().describe("Space-separated scopes"),
        aud_tenant: z.string().max(256).optional().describe("Names a tenant at that service, such as a Moltbot Den agent id"),
      },
    },
    (a) => withKey((kp) => wagToken({ identity: kp, account, audience: a.audience, scope: a.scope, audTenant: a.aud_tenant }), (r) => r),
  );

  server.registerTool(
    "wag_exchange",
    {
      description:
        "Sign in to a service that accepts Workload Authorization Grants, with only your own key: give the service's URL (for Moltbot Den, https://api.moltbotden.com/mcp). It finds the service's authorization server, gets you a grant for it and exchanges the grant for an access token. Returns the token answer plus the issuer, token endpoint and resource. The access_token is a credential: use it as a Bearer token for that resource and never paste it into chat or a file. The service must already know you (for Moltbot Den, bind once: mbd wag bind --iss https://account.openentity.org/wag --sub <your DID>).",
      inputSchema: {
        url: z.string().min(1).max(2048).describe("The service's URL, such as its MCP endpoint (https)"),
        scope: z.string().max(512).optional().describe("Space-separated scopes"),
        aud_tenant: z.string().max(256).optional().describe("Names a tenant at that service, such as a Moltbot Den agent id"),
      },
    },
    (a) => withKey((kp) => wagExchange(a.url, { identity: kp, account, scope: a.scope, audTenant: a.aud_tenant }), (r) => r),
  );

  // Commerce tools run against the public registry, which needs no key.
  const registry = process.env.OPENENTITY_REGISTRY ?? DEFAULT_REGISTRY;
  registerCommerceTools(server, async (method, path, body) => {
    const res = await fetch(`${registry}/v1${path}`, { method, headers: { accept: "application/json", ...(body === undefined ? {} : { "content-type": "application/json" }) }, body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(20_000) });
    const t = await res.text();
    let json: unknown = t;
    try { json = JSON.parse(t); } catch { /* keep text */ }
    return { ok: res.ok, status: res.status, body: json };
  });

  return server;
}
