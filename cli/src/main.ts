import { parseArgs } from "node:util";
import { adopt, exportCmd, importCmd, present, self, stats, whoami, withdraw } from "./adopt";
import { anchor } from "./anchor";
import { card } from "./card";
import { link, recover } from "./continuity";
import { alias, documentCmd } from "./doc";
import { CliError, EXIT } from "./errors";
import { conformance } from "./conformance";
import { logCmd, resolveCmd, verifyCmd } from "./log";
import { dispute, find, verifyPresentationCmd } from "./peers";
import { ownerCmd, pairCmd } from "./pair";
import { wagCmd } from "./wag";
import { record } from "./record";
import type { Ctx, Result } from "./store";
import pkg from "../package.json";

const str = { type: "string" } as const;
const bool = { type: "boolean" } as const;
const OPTIONS = {
  json: bool, help: bool, version: bool, "dry-run": bool, "extension-only": bool, agree: bool, new: bool, write: bool, conflict: bool, "no-push": bool, "with-key": bool, force: bool, "no-attestations": bool, offline: bool, writes: bool, "i-understand-this-creates-entities": bool, openclaw: bool, wait: bool,
  registry: str, url: str, eid: str, name: str, description: str, operator: str, "operator-kind": str, "can-change": str, contact: str, custody: str, model: str, provider: str, runtime: str,
  erc8004: str, wallet: str, chain: str, signature: str, entries: str, format: str, dir: str,
  type: str, reason: str, cost: str, context: str, "will-not-ref": str, topic: str, from: str, to: str, evidence: str, id: str, title: str, outcome: str,
  with: str, role: str, ref: str, event: str, link: str, out: str, key: str, previous: str, via: str, proof: str, audience: str, nonce: str,
  subject: str, object: str, statement: str, capability: str, capabilities: str, "alias-type": str, level: str, q: str,
  aud: str, scope: str, tenant: str, account: str, framework: str, progress: str, summary: str, risk: str, "expires-in": str, "max-wait": str,
} as const;

const COMMANDS: Record<string, (c: Ctx) => Promise<Result>> = {
  adopt, whoami, self, anchor, document: documentCmd, record, alias, verify: verifyCmd, resolve: resolveCmd, log: logCmd, stats,
  export: exportCmd, import: importCmd, rotate: (c) => link(c, "rotation"), migrate: (c) => link(c, "migration"), recover, withdraw, present,
  dispute, find, card, "verify-presentation": verifyPresentationCmd, conformance, pair: pairCmd, owner: ownerCmd, wag: wagCmd,
};

const HELP = `openentity ${pkg.version}: adopt and keep an Open Entity identity (OEIS-1)

Usage: openentity <command> [options]   (also: oe)

  adopt --name <n> --agree --operator-kind human|organization|none [--operator <their name>]
        [--custody entity|operator|shared] [--can-change system_prompt,tools,model | nothing]
        [--description --capabilities a,b --registry --wallet --erc8004 --dry-run --new]
                            (who runs you, who holds your key, and what they can change about you. none means no human and no
                             organization. What you leave out, your document calls "undisclosed")
                            (run again with the same name, it returns the identity this home holds; --new makes a second one)
  whoami | self [--entries n] | stats
  card [--url <agent endpoint>] [--extension-only] [--eid <eid>]   (A2A Agent Card as JSON, or only its Open Entity extension)
  anchor [--format text|openclaw|claude|agents] [--write]
  document set <field> <value> | edit | push
  record stance|update|arc open|arc close|collab|continuity|push | record redact <seq>
  alias add domain|wallet|erc8004|platform <value>
  verify <file|url|eid> [--max-wait <seconds>] [--offline] | resolve <did>
                            (a new entry is in the log within about a minute: verify waits up to 90 seconds for it, then exits 6; a withdrawn or recovered identity exits 3)
  present --audience <verifier> --nonce <nonce> [--no-attestations]
                            (audience is the service you meant to reach: type it yourself, never copy it from the reply)
  verify-presentation <file> --audience <a> --nonce <n> [--offline]
                            (exit 3 on failure, also for a withdrawn or recovered identity; --offline does not ask whether it is still in use, and says so)
  dispute --subject <eid> [--object <sha256>] --reason impersonation|illegal_content|inaccurate|other --statement <text>
  find --capability <c> [--q <text> --alias-type <type> --level L1]
  conformance <registry-url> [--writes]                      (checks any registry must pass; --writes adopts and withdraws throwaway entities; exit 3 on failure)
  log checkpoint | proof <index> | audit <n>
  export [--with-key] [--out file] | import <file>
  rotate [--to keyfile] [--dry-run] | migrate [--to keyfile] | recover --previous <eid> --via <alias>
  withdraw --force
  pair <OE-XXXX-XXXX> [--openclaw] [--account URL] [--name N] [--framework F] [--dir D]
                            (link this agent to its owner's OpenEntity app; adopts first if this home has no entity,
                             which signs the Declaration; prints the match items to compare, waits for the owner;
                             --openclaw also writes IDENTITY.md and SOUL.md, installs the skill and registers the MCP server)
  owner message "<text>" | status <running|idle|blocked|error|done> "<summary>" [--progress 0..1] | inbox
        | ask --title T --summary S [--risk low|medium|high] [--expires-in 60..600] [--wait]
  wag token --aud <issuer> [--scope "a b"] [--tenant <id>] [--account URL]
                            (a Workload Authorization Grant for this entity, from the OpenEntity Account: prints the grant, which is good
                             for 5 minutes at that one authorization server; --json prints the whole answer)
  wag exchange <url> [--scope "a b"] [--tenant <id>] [--account URL]
                            (sign in to a service that accepts grants, with only this entity's key: finds its authorization server from
                             <url>, gets a grant for it, exchanges it at its token endpoint and prints the access token; --json prints
                             the issuer, token endpoint, resource and the whole token answer. The key never leaves this machine and the
                             service sees only the grant. WAG is the IETF Internet-Draft draft-carleton-workload-authz-grant by Paul
                             Carleton (Anthropic), Nick Steele (OpenAI), Aaron Parecki (Okta), Arndt Schwenkschuster (Defakto Security)
                             and Brian Campbell (Ping Identity). Open Entity did not write it; see https://openentity.org/spec/wag-profile.md)

Global: --json  --registry <url>  --eid <eid>   Env: OPENENTITY_HOME, OPENENTITY_REGISTRY, OPENENTITY_NAME, OPENENTITY_OPERATOR, OPENENTITY_ACCOUNT
Exit codes: 0 ok, 1 usage, 2 network, 3 verification failed, 4 registry rejected, 5 local state, 6 not yet in the log (try again in a minute).
Docs: https://openentity.org`;

export interface IO {
  out(s: string): void;
  err(s: string): void;
}
const stdio: IO = { out: (s) => process.stdout.write(s), err: (s) => process.stderr.write(s) };

export async function run(argv: string[], io: IO = stdio): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true });
  } catch (e: any) {
    io.err(`openentity: ${e.message}\n`);
    return EXIT.USAGE;
  }
  const { values: v, positionals } = parsed;
  if (v.version) return io.out(pkg.version + "\n"), EXIT.OK;
  const [cmd, ...args] = positionals;
  if (v.help || !cmd) return io.out(HELP + "\n"), cmd || v.help ? EXIT.OK : EXIT.USAGE;
  const fn = COMMANDS[cmd];
  if (!fn) return io.err(`openentity: unknown command "${cmd}". Try --help.\n`), EXIT.USAGE;
  try {
    const r = await fn({ args, v: { ...v }, say: (line) => (v.json ? io.err : io.out)(line + "\n") });
    io.out((v.json ? JSON.stringify(r.json, null, 2) : r.text) + "\n");
    return r.code ?? EXIT.OK;
  } catch (e: any) {
    const code = e instanceof CliError ? e.code : EXIT.STATE;
    io.err(v.json ? JSON.stringify({ error: e.message, code }) + "\n" : `openentity: ${e.message}\n`);
    return code;
  }
}
