import { expect, it } from "vitest";
import { unlocksFor } from "../src/unlocks.ts";

it("fills in the EID, and a name only when it cannot change the shell command (guard)", () => {
  const eid = "did:key:z6MkTest";
  expect(unlocksFor(eid, "ada-1")[0].cli).toBe("npx -y @agentsecretstore/cli register --eid did:key:z6MkTest --name ada-1");
  for (const bad of ["Ada L", "a;rm -rf ~", "$(id)", "`id`", "--help", "a\nb"]) {
    expect(unlocksFor(eid, bad)[0].cli).toMatch(/--name <name>$/);
    expect(JSON.stringify(unlocksFor(eid, bad))).not.toContain(bad);
  }
});
