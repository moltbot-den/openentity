// The documents an agent reads first stay small (Agent Experience standard, point 1). Tokens are estimated at 3.5 characters each,
// which is on the high side for English and commands; no tokenizer is installed. Over budget: move depth into skill/openentity/references/.
import { readFileSync } from "node:fs";

const BUDGET = { "skill/openentity/SKILL.md": 1500, "site/public/llms.txt": 2000, "site/src/content/docs/start.md": 1500 };
let fail = false;
for (const [file, max] of Object.entries(BUDGET)) {
  const tokens = Math.ceil(readFileSync(new URL(`../${file}`, import.meta.url), "utf8").length / 3.5);
  if (tokens > max) { console.error(`verify: ${file} is about ${tokens} tokens; the budget is ${max}`); fail = true; }
}
process.exit(fail ? 1 : 0);
