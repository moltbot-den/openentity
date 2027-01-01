import { expect, it } from "vitest";
import { clientOf, logged, routeOf } from "../src/reqlog.ts";

const line = async (door: string, req: Request, res: Response) => {
  let out = "";
  expect(await logged(door, req, async () => res, (l) => void (out = l))).toBe(res);
  return { out, json: JSON.parse(out) };
};

it("logs the route, never an identifier, query, address, token or body (guard: privacy)", async () => {
  const req = new Request("https://openentity.org/v1/entities/did:key:z6MkSecretOne/record?email=a@b.example", {
    headers: { "x-forwarded-for": "203.0.113.9", "cloudfront-viewer-address": "203.0.113.9:1", authorization: "Bearer tok_123456789", "user-agent": "python-urllib/3.14 (host alice)" },
  });
  const { out, json } = await line("site", req, Response.json({ error: "entity_not_found", message: "no entity did:key:z6MkSecretOne" }, { status: 404 }));
  expect(json).toMatchObject({ req: "site", m: "GET", route: "/v1/entities/:eid/record", s: 404, client: "python-urllib", error: "entity_not_found" });
  for (const s of ["z6Mk", "b.example", "203.0", "tok_", "alice"]) expect(out).not.toContain(s);
});

it("names the MCP method and tool but not the arguments, which can hold a private key", async () => {
  const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "openentity_record", arguments: { private_key_jwk: { d: "SECRET" } } } });
  const { out, json } = await line("mcp", new Request("https://mcp.openentity.org/mcp", { method: "POST", body }), Response.json({}));
  expect(json).toMatchObject({ mcp: "tools/call", tool: "openentity_record" });
  expect(out).not.toContain("SECRET");
});

it("replaces what looks like an identifier", () => {
  expect(routeOf("/v1/log/proof/229")).toBe("/v1/log/proof/:n");
  expect(routeOf("/v1/mandates/md_aaaaaaaaaaaaaaaa/status")).toBe("/v1/mandates/:id/status");
  expect(routeOf("/someone@example.com")).toBe("/:other");
  expect(routeOf("/" + "x".repeat(300))).toBe("/:other");
  expect(routeOf("/skill.md")).toBe("/skill.md");
  expect(routeOf("/")).toBe("/");
});

it("reads the client's product name, and a crawler's own name", () => {
  expect(clientOf("openentity-cli/0.8.0")).toBe("openentity-cli");
  expect(clientOf("Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)")).toBe("gptbot");
  expect(clientOf(null)).toBe("none");
});

it("an unreadable body or answer still returns the response", async () => {
  const { json } = await line("mcp", new Request("https://mcp.openentity.org/mcp", { method: "POST", body: "{" }), new Response("x", { status: 400, headers: { "content-type": "application/json" } }));
  expect(json.s).toBe(400);
});
