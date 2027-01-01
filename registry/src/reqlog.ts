// One log line per HTTP request, so traffic, the adopt funnel and the causes of 4xx answers can be counted.
// Never written: an address, a query string, a header other than the client's product name, a body, or an identifier.

const seg = (s: string) =>
  /^(did|eid)(:|%3A)/i.test(s) ? ":eid"
  : /^[0-9a-f]{16,}$/i.test(s) || /^[0-9a-f]{8}-[0-9a-f-]{27}$/i.test(s) ? ":hex"
  : /^\d+$/.test(s) ? ":n"
  : /^[A-Za-z]{2,5}_[A-Za-z0-9_-]{8,}$/.test(s) || /^OE-/i.test(s) ? ":id"
  : /@|%40/.test(s) || s.length > 48 ? ":other" // an address or a pasted token must not land in the log
  : s.replace(/[^A-Za-z0-9._~-]/g, "_");

/** The path with every identifier replaced: `/v1/entities/did:key:z6Mk.../record` is `/v1/entities/:eid/record`. */
export const routeOf = (path: string): string => path.split("/").slice(0, 9).map((s) => s && seg(s)).join("/").slice(0, 160) || "/";

/** The client's product name without version or platform: `python-urllib`, `openentity-cli`, `Mozilla`. Crawlers name themselves after the first token. */
export function clientOf(ua: string | null | undefined): string {
  const bot = /\b([A-Za-z][A-Za-z-]{1,28}(?:bot|crawler|spider|-User))\b/i.exec(ua ?? "");
  return (bot?.[1] ?? /^[A-Za-z][A-Za-z0-9._-]{0,31}/.exec(ua ?? "")?.[0] ?? "none").toLowerCase();
}

/** For an MCP call: its method, and the tool's name on tools/call. Arguments can hold a key and are never read out. */
async function mcpOf(req: Request): Promise<Record<string, string>> {
  const word = (v: unknown) => (typeof v === "string" && /^[a-z][a-z_/]{0,47}$/.test(v) ? v : "other");
  try {
    const b = await req.json() as { method?: unknown; params?: { name?: unknown } };
    return { mcp: word(b.method), ...(b.method === "tools/call" ? { tool: word(b.params?.name) } : {}) };
  } catch { return {}; }
}

/** Answers the request with `run` and logs it. `host` names the door: site, mcp, hub or account. Logging never fails a request. */
export async function logged(door: string, req: Request, run: () => Promise<Response>, write: (line: string) => void = console.log): Promise<Response> {
  const start = Date.now(), copy = door === "mcp" && req.method === "POST" ? req.clone() : null;
  const res = await run();
  try {
    // The `error` code of a small JSON refusal is the cause of a 4xx; messages can quote input and stay out.
    let error: unknown;
    if (res.status >= 400 && res.headers.get("content-type")?.includes("json")) error = (await res.clone().json().catch(() => null))?.error;
    write(JSON.stringify({
      req: door, m: req.method, route: routeOf(new URL(req.url).pathname), s: res.status, ms: Date.now() - start, client: clientOf(req.headers.get("user-agent")),
      ...(typeof error === "string" && /^[a-z_]{1,48}$/.test(error) ? { error } : {}), ...(copy ? await mcpOf(copy) : {}),
    }));
  } catch { /* a request is never refused because its log line failed */ }
  return res;
}
