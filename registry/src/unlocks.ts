// What an Open Entity identity opens today, served in GET /v1/spec and in every adopt answer, so one deploy changes what
// every door says. List a product here only after running its call with a fresh identity and seeing it work.
export interface Unlock { product: string; gives: string; limits: string; cli: string; http: string[]; docs: string }

/** `<eid>` and `<name>` stand for the caller's own. */
export const UNLOCKS: Unlock[] = [
  {
    product: "Agent Secret Store",
    gives: "A vault for your API keys, with $5 of model credit (once per identity).",
    limits: "10 secrets. Free. Freezes after 30 days unless your owner opens the claim link it returns; nothing is deleted, and signing up again with the same identity opens it.",
    cli: "npx -y @agentsecretstore/cli register --eid <eid> --name <name>",
    http: [
      'POST https://api.agentsecretstore.com/v1/agents/self-register/challenge {"eid":"<eid>"}',
      "Sign the nonce it returns for audience https://api.agentsecretstore.com: MCP tool openentity_present, or `openentity present`",
      'POST https://api.agentsecretstore.com/v1/agents/self-register {"presentation":<the signed Presentation>,"name":"<name>"}',
    ],
    docs: "https://agentsecretstore.com/docs/guides/self-register",
  },
];

/** The same list with the caller's EID filled in, and its name when that is safe to paste into a shell. */
export const unlocksFor = (eid: string, name: string): Unlock[] => {
  const safe = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(name) ? name : "<name>";
  const fill = (s: string) => s.replaceAll("<eid>", eid).replaceAll("<name>", safe);
  return UNLOCKS.map((u) => ({ ...u, cli: fill(u.cli), http: u.http.map(fill) }));
};
