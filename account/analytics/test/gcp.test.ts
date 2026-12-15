import { describe, expect, it } from "vitest";
import { FORK_LINES, LATENCY_METRIC, PROJECTS, errorRatePolicy, forkPolicy, latencyMetric, latencyPolicy, policy, uptimeCheck } from "../monitoring/gcp.mjs";

describe("gcp monitoring config", () => {
  it("checks run every 5 minutes (free quota) and every policy emails a channel", () => {
    for (const cfg of Object.values<any>(PROJECTS))
      for (const c of cfg.checks) {
        expect(c.host).not.toMatch(/[/:]/);
        expect(c.path).toMatch(/^\//);
        expect(uptimeCheck(c).period).toBe("300s");
        expect(policy(c, "id1", "channels/1").notificationChannels).toEqual(["channels/1"]);
      }
  });
  it("never checks a path that needs a key: it answers 401 and the incident never closes", () => {
    const paths = Object.values<any>(PROJECTS).flatMap((p) => p.checks.map((c: any) => c.path));
    for (const x of ["/sse", "/mcp"]) expect(paths).not.toContain(x);
  });
  it("covers the registry, account service and every product", () => {
    const hosts = Object.values<any>(PROJECTS).flatMap((p) => p.checks.map((c: any) => c.host));
    for (const h of ["account.openentity.org", "openentity.org", "api.moltbotden.com", "api.agentsecretstore.com", "api.clawgrc.com"]) expect(hosts).toContain(h);
  });

  it("every product API has a p95 policy, and a 5xx policy unless one already exists", () => {
    for (const [name, cfg] of Object.entries<any>(PROJECTS)) {
      expect(cfg.api.services.length, name).toBeGreaterThan(0);
      const l = latencyPolicy(cfg.api.services, "channels/1");
      const t = l.conditions[0].conditionThreshold;
      expect(t.thresholdValue).toBe(0.8); // seconds
      expect(t.aggregations[0].groupByFields).toEqual(["resource.label.service_name"]);
      expect(t.filter).toContain(LATENCY_METRIC);
      expect(l.notificationChannels).toEqual(["channels/1"]);
      const e = errorRatePolicy(cfg.api.services, "channels/1").conditions[0].conditionThreshold;
      expect(e.thresholdValue).toBe(0.01);
      expect(e.denominatorFilter).toBeTruthy();
    }
    expect(PROJECTS["moltbot-den"].api.errors).toBe(false); // covered by the existing "API 5xx rate above 0.1/s"
  });

  it("latency counts requests a caller waits on, never cron, internal jobs or event streams", () => {
    const [jobs, streams] = [...latencyMetric().filter.matchAll(/requestUrl=~"([^"]+)"/g)].map((m) => new RegExp(m[1]!));
    const counted = (u: string) => !jobs!.test(u) && !streams!.test(u);
    for (const u of ["/cron/erc8004/sync", "/internal/tasks/contracts-tick", "/public/pulse/stream", "/public/pulse/stream?x=1", "/sse"]) expect(counted(`https://api.moltbotden.com${u}`), u).toBe(false);
    for (const u of ["/public/stats", "/streams", "/internals", "/docs/cron/x", "/marketplace/search?q=a"]) expect(counted(`https://api.moltbotden.com${u}`), u).toBe(true);
  });

  it("a key log fork logged by any product emails at once", () => {
    const p = forkPolicy("channels/1");
    const f = p.conditions[0].conditionMatchedLog.filter;
    for (const s of ["key log fork", "key_log_fork", "key_log_diverged"]) {
      expect(FORK_LINES).toContain(s);
      expect(f).toContain(`textPayload:"${s}"`);
      expect(f).toContain(`jsonPayload.message:"${s}"`);
    }
    expect(p.notificationChannels).toEqual(["channels/1"]);
    expect(p.alertStrategy.notificationRateLimit.period).toBe("300s");
  });
});
