// Registry (OpenEntity stack) monitoring: Lambda alarms, CloudFront 5xx rate, the cron heartbeat and a scheduled Lambda uptime probe.
// Mail goes out for two things only: a target is down, or the cron that signs the log and stores its snapshots stopped. Self-contained and deployed on its own (see app.ts); the OpenEntity stack is not edited.
import { fileURLToPath } from "node:url";
import { Duration } from "aws-cdk-lib";
import * as cloudwatch from "aws-cdk-lib/aws-cloudwatch";
import * as events from "aws-cdk-lib/aws-events";
import * as targets from "aws-cdk-lib/aws-events-targets";
import * as iam from "aws-cdk-lib/aws-iam";
import * as lambda from "aws-cdk-lib/aws-lambda";
import * as nodejs from "aws-cdk-lib/aws-lambda-nodejs";
import { Construct } from "constructs";
import { AccountServiceMonitoring, edge5xxAlarm } from "./aws.ts";
import { OperationsDashboard } from "./dashboard.ts";
import { SignalAlarms } from "./signals.ts";
import type { Target } from "./probe.ts";

export type RegistryMonitoringProps = {
  alertEmail: string;
  stage: "production" | "staging";
  /** Physical name of the registry app Lambda (OpenEntity stack output FunctionName). */
  functionName: string;
  /** CloudFront distribution ids to watch for 5xx (stack outputs DistributionId, McpDistributionId, hub). */
  distributionIds: string[];
  probeTargets: Target[];
};

export class RegistryMonitoring extends Construct {
  readonly probeFn: nodejs.NodejsFunction;

  constructor(scope: Construct, id: string, props: RegistryMonitoringProps) {
    super(scope, id);
    const mail: cloudwatch.Alarm[] = [];

    props.distributionIds.forEach((d, i) => edge5xxAlarm(this, `Edge5xx${i}`, d)); // measured at the edge: what a visitor sees

    // The cron is rate(1 minute) with no retries and its Errors share the app's metric. scheduled() emits ScheduledOk after a fully
    // successful run (every 10 minutes); three silent 10-minute periods, whether from a crash, a failed step, a stale checkpoint or a
    // missing snapshot, raise this alarm: the log's own record is at risk.
    mail.push(new cloudwatch.Alarm(this, "CronStalled", {
      metric: new cloudwatch.Metric({ namespace: "OpenEntity", metricName: "ScheduledOk", statistic: "Sum", period: Duration.minutes(10) }),
      threshold: 1, evaluationPeriods: 3, comparisonOperator: cloudwatch.ComparisonOperator.LESS_THAN_THRESHOLD, treatMissingData: cloudwatch.TreatMissingData.BREACHING,
      alarmDescription: "The registry cron has not finished for 30 minutes: no signed checkpoint, no snapshot",
    }));

    // Uptime probe: one alarm per target. A dead probe is an outage too, so missing data breaches.
    this.probeFn = new nodejs.NodejsFunction(this, "Probe", {
      entry: fileURLToPath(new URL("./probe.ts", import.meta.url)),
      runtime: lambda.Runtime.NODEJS_22_X, timeout: Duration.seconds(30), memorySize: 128,
      environment: { TARGETS: JSON.stringify(props.probeTargets) },
      bundling: { format: nodejs.OutputFormat.ESM, minify: true, target: "node22", mainFields: ["module", "main"], banner: "import { createRequire } from 'module'; const require = createRequire(import.meta.url);", externalModules: ["@aws-sdk/*"] },
    });
    this.probeFn.addToRolePolicy(new iam.PolicyStatement({ actions: ["cloudwatch:PutMetricData"], resources: ["*"], conditions: { StringEquals: { "cloudwatch:namespace": "OpenEntity/Uptime" } } }));
    new events.Rule(this, "ProbeSchedule", { schedule: events.Schedule.rate(Duration.minutes(5)), targets: [new targets.LambdaFunction(this.probeFn)] });
    props.probeTargets.forEach((t, i) =>
      mail.push(new cloudwatch.Alarm(this, `Down${i}`, {
        evaluationPeriods: 2, threshold: 1, comparisonOperator: cloudwatch.ComparisonOperator.LESS_THAN_THRESHOLD, treatMissingData: cloudwatch.TreatMissingData.BREACHING,
        metric: new cloudwatch.Metric({ namespace: "OpenEntity/Uptime", metricName: "Up", dimensionsMap: { Target: t.name }, statistic: "Minimum", period: Duration.minutes(5) }),
        alarmDescription: `${t.name} is down: ${t.url}`,
      })));

    new SignalAlarms(this, "Signals", { stage: props.stage });

    new OperationsDashboard(this, "Dashboard", {
      name: `OpenEntity-${props.stage}`, registryFunctionName: props.functionName, distributionIds: props.distributionIds,
      probeTargets: props.probeTargets, accountPrefix: props.stage === "production" ? "OpenEntityAccount-" : "OpenEntityAccountStaging-",
    });

    new AccountServiceMonitoring(this, "Monitoring", {
      stage: props.stage, mail: { to: props.alertEmail, alarms: mail },
      functions: [lambda.Function.fromFunctionName(this, "Registry", props.functionName)],
    });
  }
}
