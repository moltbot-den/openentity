// `openentity wag token|exchange`: Workload Authorization Grants (spec/wag-profile.md) for the entity this CLI keeps.
// WAG is the IETF Internet-Draft draft-carleton-workload-authz-grant by Paul Carleton (Anthropic), Nick Steele (OpenAI), Aaron Parecki (Okta),
// Arndt Schwenkschuster (Defakto Security) and Brian Campbell (Ping Identity); the SDK does the work (wagToken, wagExchange).
import { wagExchange, wagToken } from "@openentity/sdk";
import { usage } from "./errors";
import { accountOf, cliError } from "./pair";
import { loadEntity, type Ctx, type Result } from "./store";

const USAGE = 'wag token --aud <issuer> [--scope "a b"] [--tenant <id>] | wag exchange <url> [--scope "a b"] [--tenant <id>]   (both take --account URL)';

export async function wagCmd({ args, v }: Ctx): Promise<Result> {
  const [sub, ...rest] = args;
  if (sub !== "token" && sub !== "exchange") throw usage(USAGE);
  const common = { account: accountOf(v), ...(v.scope ? { scope: v.scope } : {}), ...(v.tenant ? { audTenant: v.tenant } : {}) };
  if (sub === "token" ? !v.aud || rest.length : rest.length !== 1) throw usage(USAGE);
  const e = await loadEntity(v);
  try {
    if (sub === "token") {
      const r = await wagToken({ identity: e.kp, audience: v.aud!, ...common });
      return { json: r, text: r.grant };
    }
    const r = await wagExchange(rest[0], { identity: e.kp, ...common });
    return { json: { issuer: r.issuer, token_endpoint: r.tokenEndpoint, resource: r.resource, response: r.response }, text: r.response.access_token };
  } catch (err) {
    throw cliError(err);
  }
}
