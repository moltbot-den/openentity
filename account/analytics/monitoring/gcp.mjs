// Idempotent GCP Cloud Monitoring setup: email channel, Cloud Run dashboard, uptime checks and their alert policies.
//   node gcp.mjs           apply
//   node gcp.mjs --dry-run print what would be created
// Auth: the active gcloud account (claude-ops). Uses the REST API, so no gcloud alpha component is needed.
// Cost: uptime checks run every 5 minutes (about 52k executions each per month; the free quota is 1M per project).
import { execFileSync } from "node:child_process";

const EMAIL = process.env.OPS_EMAIL ?? "will@moltbotden.com"; // the address already on the moltbot-den "Owner" channel
const dry = process.argv.includes("--dry-run");

// Each product project: Cloud Run dashboard title and the uptime checks to own. Existing checks keep their names.
export const PROJECTS = {
  "moltbot-den": {
    dashboard: "Moltbot Den: Cloud Run",
    api: { services: ["moltbotden-api"], errors: false }, // "API 5xx rate above 0.1/s" already covers 5xx
    checks: [
      { name: "API /health", host: "api.moltbotden.com", path: "/health", noPolicy: true }, // existing "API down" policy covers it,
      { name: "Web /", host: "moltbotden.com", path: "/", noPolicy: true },
      { name: "openentity-registry /v1/stats", host: "openentity.org", path: "/v1/stats" },
      { name: "securemyagent-site /", host: "securemyagent.ai", path: "/" },
      { name: "securemyagent-api /health", host: "api.securemyagent.ai", path: "/health" },
      { name: "account-service jwks", host: "account.openentity.org", path: "/.well-known/jwks.json" },
    ],
  },
  "agent-secret-store": {
    dashboard: "Agent Secret Store: Cloud Run",
    api: { services: ["ass-api", "ass-gateway"], errors: true },
    checks: [
      { name: "ass-api-uptime", host: "api.agentsecretstore.com", path: "/v1/health" },
      { name: "ass-frontend-uptime", host: "agentsecretstore.com", path: "/" },
      { name: "ass-mcp-uptime", host: "mcp.agentsecretstore.com", path: "/health" },
    ],
  },
  clawgrc: {
    dashboard: "ClawGRC: Cloud Run",
    api: { services: ["api-gateway"], errors: true },
    checks: [{ name: "clawgrc-api /health", host: "api.clawgrc.com", path: "/health" }],
  },
};

const token = () => execFileSync("gcloud", ["auth", "print-access-token"], { encoding: "utf8" }).trim();
async function api(method, url, body, base = "https://monitoring.googleapis.com/v3") {
  const r = await fetch(`${base}/${url}`, {
    method, headers: { authorization: `Bearer ${token()}`, "content-type": "application/json" }, body: body && JSON.stringify(body),
  });
  const j = await r.json();
  if (!r.ok) throw new Error(`${method} ${url}: ${r.status} ${JSON.stringify(j.error ?? j)}`);
  return j;
}
const list = async (project, kind, key) => (await api("GET", `projects/${project}/${kind}`))[key] ?? [];

const tile = (title, filter, aligner, reducer, unit) => ({
  title,
  xyChart: { dataSets: [{ plotType: "LINE", timeSeriesQuery: { timeSeriesFilter: { filter, aggregation: { alignmentPeriod: "60s", perSeriesAligner: aligner, crossSeriesReducer: reducer, groupByFields: ["resource.label.service_name"] } } } }], yAxis: { label: unit } },
});
const uptimeTile = () => ({
  title: "Uptime checks (fraction passing)",
  xyChart: { dataSets: [{ plotType: "LINE", timeSeriesQuery: { timeSeriesFilter: { filter: 'metric.type="monitoring.googleapis.com/uptime_check/check_passed" resource.type="uptime_url"', aggregation: { alignmentPeriod: "300s", perSeriesAligner: "ALIGN_FRACTION_TRUE", crossSeriesReducer: "REDUCE_MEAN", groupByFields: ["resource.label.host"] } } } }], yAxis: { label: "passing" } },
});
export const dashboard = (title) => ({
  displayName: title,
  gridLayout: {
    columns: 2,
    widgets: [
      tile("Request latency p95 (ms)", 'metric.type="run.googleapis.com/request_latencies" resource.type="cloud_run_revision"', "ALIGN_PERCENTILE_95", "REDUCE_PERCENTILE_95", "ms"),
      tile("5xx requests per minute", 'metric.type="run.googleapis.com/request_count" resource.type="cloud_run_revision" metric.label.response_code_class="5xx"', "ALIGN_RATE", "REDUCE_SUM", "req/s"),
      uptimeTile(),
      tile("Container instances", 'metric.type="run.googleapis.com/container/instance_count" resource.type="cloud_run_revision"', "ALIGN_MEAN", "REDUCE_SUM", "instances"),
    ].map((w) => ({ ...w })),
  },
});

export const uptimeCheck = (c) => ({
  displayName: c.name, period: "300s", timeout: "10s",
  monitoredResource: { type: "uptime_url", labels: { host: c.host } },
  httpCheck: { path: c.path, port: 443, useSsl: true, validateSsl: true, requestMethod: "GET" },
});
export const policy = (c, checkId, channel) => ({
  displayName: `Uptime: ${c.name}`, combiner: "OR", enabled: !c.disabled, notificationChannels: [channel],
  conditions: [{ displayName: `${c.name} failing`, conditionThreshold: {
    filter: `metric.type="monitoring.googleapis.com/uptime_check/check_passed" AND metric.label.check_id="${checkId}" AND resource.type="uptime_url"`,
    aggregations: [{ alignmentPeriod: "1200s", perSeriesAligner: "ALIGN_NEXT_OLDER", crossSeriesReducer: "REDUCE_COUNT_FALSE", groupByFields: ["resource.label.*"] }],
    comparison: "COMPARISON_GT", thresholdValue: 1, duration: "60s", trigger: { count: 1 } } }],
});

const svc = (names) => `resource.label.service_name=one_of(${names.map((n) => `"${n}"`).join(",")})`;
const RUN = 'resource.type="cloud_run_revision"';
/**
 * Latency of the requests a caller waits on, from the request log: Cloud Run's own request_latencies also counts cron and internal
 * jobs (seconds by design) and event streams (as long as the connection), which have no 800 ms target.
 */
export const LATENCY_METRIC = "user_request_latency";
export const latencyMetric = () => ({
  name: LATENCY_METRIC, description: "Cloud Run request latency in seconds without cron, internal and stream routes",
  filter: `${RUN} AND logName:"run.googleapis.com%2Frequests" AND NOT httpRequest.requestUrl=~"^https?://[^/]+/(cron|internal)/" AND NOT httpRequest.requestUrl=~"/(stream|sse|ws)([/?]|$)"`,
  valueExtractor: "EXTRACT(httpRequest.latency)",
  bucketOptions: { exponentialBuckets: { numFiniteBuckets: 64, growthFactor: 1.2, scale: 0.01 } }, // 10 ms to about 20 minutes
  metricDescriptor: { metricKind: "DELTA", valueType: "DISTRIBUTION", unit: "s" },
});
/** p95 of those requests above 800 ms for 5 minutes (PLAN 13.3: account service p95 target, applied to every API). One series per service: per revision, one slow request on a draining revision is its whole p95. */
export const latencyPolicy = (names, channel) => ({
  displayName: `p95 latency above 800 ms: ${names.join(", ")}`, combiner: "OR", enabled: true, notificationChannels: [channel],
  conditions: [{ displayName: "p95 above 800 ms", conditionThreshold: {
    filter: `metric.type="logging.googleapis.com/user/${LATENCY_METRIC}" AND ${RUN} AND ${svc(names)}`,
    aggregations: [{ alignmentPeriod: "300s", perSeriesAligner: "ALIGN_DELTA", crossSeriesReducer: "REDUCE_PERCENTILE_95", groupByFields: ["resource.label.service_name"] }],
    comparison: "COMPARISON_GT", thresholdValue: 0.8, duration: "300s", trigger: { count: 1 } } }],
  alertStrategy: { autoClose: "1800s" }, // without it an incident whose series goes quiet stays open 7 days
});
/**
 * 5xx responses above 1% of requests for 5 minutes, and at least 3 of them: at 10 requests a minute one failure is already 2%.
 * Mails nobody: the alert loop (oneentity scripts/alert-triage.py) reads it. An API that is down mails through its uptime check.
 */
export const errorRatePolicy = (names) => {
  const agg = [{ alignmentPeriod: "300s", perSeriesAligner: "ALIGN_RATE", crossSeriesReducer: "REDUCE_SUM" }];
  const req = `metric.type="run.googleapis.com/request_count" AND ${RUN} AND ${svc(names)}`;
  return {
    displayName: `5xx above 1%: ${names.join(", ")}`, combiner: "AND", enabled: true, notificationChannels: [],
    conditions: [{ displayName: "5xx ratio above 1%", conditionThreshold: {
      filter: `${req} AND metric.label.response_code_class="5xx"`, aggregations: agg,
      denominatorFilter: req, denominatorAggregations: agg,
      comparison: "COMPARISON_GT", thresholdValue: 0.01, duration: "0s", trigger: { count: 1 } } },
    { displayName: "at least 3 in 5 minutes", conditionThreshold: {
      filter: `${req} AND metric.label.response_code_class="5xx"`, aggregations: [{ ...agg[0], perSeriesAligner: "ALIGN_DELTA" }],
      comparison: "COMPARISON_GT", thresholdValue: 2, duration: "0s", trigger: { count: 1 } } }],
    alertStrategy: { autoClose: "1800s" },
  };
};

// Each product's log line when an owner's key log forks and that owner's approvals stop (gate re-verify N2):
// ClawGRC "key log fork", Agent Secret Store "key_log_diverged", Moltbot Den "key_log_fork".
export const FORK_LINES = ["key log fork", "key_log_fork", "key_log_diverged"];
/** Emails the moment any product logs a key log fork: that owner cannot approve until the logs agree. */
export const forkPolicy = (channel) => ({
  displayName: "Owner key log fork", combiner: "OR", enabled: true, notificationChannels: [channel],
  conditions: [{ displayName: "key log fork logged", conditionMatchedLog: {
    filter: `${RUN} AND (${FORK_LINES.flatMap((s) => [`textPayload:"${s}"`, `jsonPayload.message:"${s}"`]).join(" OR ")})` } }],
  alertStrategy: { notificationRateLimit: { period: "300s" }, autoClose: "1800s" }, // a log-match condition requires the rate limit
});

async function ensure(project, kind, key, displayName, make, label, update = "") {
  const found = (await list(project, kind, key)).find((x) => x.displayName === displayName);
  if (found && update) {
    console.log(`${project}: update ${label} "${displayName}"`);
    return dry ? found : api("PATCH", `${found.name}?updateMask=${update}`, make());
  }
  if (found) { console.log(`${project}: ${label} "${displayName}" exists`); return found; }
  console.log(`${project}: create ${label} "${displayName}"`);
  return dry ? { name: `${project}/dry`, displayName } : api("POST", `projects/${project}/${kind}`, make());
}

if (process.argv[1] === new URL(import.meta.url).pathname) {
  for (const [project, cfg] of Object.entries(PROJECTS)) {
    // Reuse an existing email channel for this address; create one only when the project has none.
    let ch = (await list(project, "notificationChannels", "notificationChannels")).find((c) => c.type === "email" && c.labels?.email_address === EMAIL);
    if (!ch) {
      console.log(`${project}: create email channel`);
      ch = dry ? { name: `${project}/dry` } : await api("POST", `projects/${project}/notificationChannels`, { type: "email", displayName: `Ops email (${EMAIL})`, labels: { email_address: EMAIL } });
    }
    // Dashboards live on the v1 endpoint.
    const dl = await fetch(`https://monitoring.googleapis.com/v1/projects/${project}/dashboards`, { headers: { authorization: `Bearer ${token()}` } }).then((r) => r.json());
    // One dashboard per product, kept in step with this file (created, or updated in place).
    const have = (dl.dashboards ?? []).find((d) => d.displayName === cfg.dashboard);
    const url = `https://monitoring.googleapis.com/v1/${have ? have.name : `projects/${project}/dashboards`}`;
    if (dry) console.log(`${project}: ${have ? "update" : "create"} dashboard`);
    else {
      const r = await fetch(url, { method: have ? "PATCH" : "POST", headers: { authorization: `Bearer ${token()}`, "content-type": "application/json" }, body: JSON.stringify(have ? { ...dashboard(cfg.dashboard), etag: have.etag } : dashboard(cfg.dashboard)) });
      if (!r.ok) throw new Error(`dashboard ${project}: ${await r.text()}`);
      console.log(`${project}: ${have ? "updated" : "created"} dashboard`);
    }
    if (cfg.api) {
      console.log(`${project}: log metric ${LATENCY_METRIC}`);
      // PUT creates or updates; the policy needs the metric to exist first.
      if (!dry) await api("PUT", `projects/${project}/metrics/${LATENCY_METRIC}`, latencyMetric(), "https://logging.googleapis.com/v2");
      const lp = latencyPolicy(cfg.api.services, ch.name);
      await ensure(project, "alertPolicies", "alertPolicies", lp.displayName, () => lp, "alert policy", "conditions,alertStrategy");
      if (cfg.api.errors) {
        const ep = errorRatePolicy(cfg.api.services);
        await ensure(project, "alertPolicies", "alertPolicies", ep.displayName, () => ep, "alert policy", "combiner,conditions,alertStrategy,notificationChannels");
      }
    }
    const fp = forkPolicy(ch.name);
    await ensure(project, "alertPolicies", "alertPolicies", fp.displayName, () => fp, "alert policy");
    for (const c of cfg.checks) {
      const check = await ensure(project, "uptimeCheckConfigs", "uptimeCheckConfigs", c.name, () => uptimeCheck(c), "uptime check");
      const checkId = check.name.split("/").pop();
      if (!c.noPolicy) await ensure(project, "alertPolicies", "alertPolicies", `Uptime: ${c.name}`, () => policy(c, checkId, ch.name), "alert policy");
    }
  }
}
