// Alarms for a service's Lambdas. They mail nobody: the alert loop (oneentity scripts/alert-triage.py) reads the alarm history.
// Only the alarms passed as `mail` reach a person: a site or API down, a key log fork, payments, data at risk. A stack with none of those
// gets no topic and no relay. Cost: standard alarms, one SNS topic and a tiny relay Lambda (SNS -> Customer.io email; no confirmation click).
import { fileURLToPath } from "node:url";
import { Duration, Stack } from "aws-cdk-lib";
import * as iam from "aws-cdk-lib/aws-iam";
import * as nodejs from "aws-cdk-lib/aws-lambda-nodejs";
import * as lambdaLib from "aws-cdk-lib/aws-lambda";
import * as cloudwatch from "aws-cdk-lib/aws-cloudwatch";
import { SnsAction } from "aws-cdk-lib/aws-cloudwatch-actions";
import type * as lambda from "aws-cdk-lib/aws-lambda";
import * as sns from "aws-cdk-lib/aws-sns";
import { LambdaSubscription } from "aws-cdk-lib/aws-sns-subscriptions";
import { Construct } from "constructs";
import { cioParamNames, PARAM_PATH } from "./relay.ts";

export type AccountServiceMonitoringProps = {
  stage: "production" | "staging";
  /** Errors and Throttles alarms on each. functions[0] serves a function URL: p95 reads that URL's latency, so cron runs on the same Lambda do not count. */
  functions: lambda.IFunction[];
  /** The alarms that mail a person, and the address. Production only. They reach it through the relay Lambda, so no confirmation click is needed. */
  mail?: { to: string; alarms: cloudwatch.Alarm[]; ssmKeyArn?: string };
};

/** A rate or percentile says something only above this many requests in a 5-minute window; a 5xx rate also needs this many failures. */
export const MIN_REQUESTS = 50;
export const MIN_ERRORS = 3;

export class AccountServiceMonitoring extends Construct {
  constructor(scope: Construct, id: string, props: AccountServiceMonitoringProps) {
    super(scope, id);
    if (props.mail) {
      if (props.stage !== "production") throw new Error("staging never mails anybody");
      this.mail(props.mail, props.stage);
    }
    const base = { evaluationPeriods: 1, treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING, comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD } as const;

    props.functions.forEach((fn, i) => {
      new cloudwatch.Alarm(this, `Errors${i}`, { ...base, metric: fn.metricErrors({ period: Duration.minutes(5), statistic: "Sum" }), threshold: 1, alarmDescription: `${fn.functionName}: Lambda errors` });
      new cloudwatch.Alarm(this, `Throttles${i}`, { ...base, metric: fn.metricThrottles({ period: Duration.minutes(5), statistic: "Sum" }), threshold: 1, alarmDescription: `${fn.functionName}: Lambda throttles` });
    });

    // p95 latency above 800 ms for 15 minutes and 5xx above 1% for 10, each only in windows with enough requests: with 3 requests a minute
    // one cold start is the whole p95 (every firing before 2027-01-02 was that).
    const period = Duration.minutes(5);
    const url = (metricName: string, statistic: string) => props.functions[0].metric(metricName, { period, statistic });
    new cloudwatch.Alarm(this, "P95", { ...base, evaluationPeriods: 3, threshold: 800, alarmDescription: "p95 latency above 800 ms for 15 minutes",
      metric: new cloudwatch.MathExpression({ expression: `IF(c >= ${MIN_REQUESTS}, p, 0)`, usingMetrics: { p: url("UrlRequestLatency", "p95"), c: url("UrlRequestCount", "Sum") }, period, label: "p95" }) });
    new cloudwatch.Alarm(this, "Rate5xx", { ...base, evaluationPeriods: 2, threshold: 1, alarmDescription: "5xx above 1% for 10 minutes",
      metric: new cloudwatch.MathExpression({ expression: `IF(n >= ${MIN_REQUESTS} AND e >= ${MIN_ERRORS}, 100 * e / n, 0)`, usingMetrics: { e: url("Url5xxCount", "Sum"), n: url("UrlRequestCount", "Sum") }, period, label: "5xx rate" }) });
  }

  /** The topic and the relay Lambda that mail a person when one of these alarms fires, and again when it resolves. */
  private mail(mail: NonNullable<AccountServiceMonitoringProps["mail"]>, stage: "production"): void {
    const topic = new sns.Topic(this, "Alerts", { enforceSSL: true });
    const relay = new nodejs.NodejsFunction(this, "Relay", {
      entry: fileURLToPath(new URL("./relay.ts", import.meta.url)),
      runtime: lambdaLib.Runtime.NODEJS_22_X,
      timeout: Duration.seconds(20),
      memorySize: 128,
      environment: { STAGE: stage, TOPIC_ARN: topic.topicArn, ALERT_EMAIL: mail.to },
      bundling: { format: nodejs.OutputFormat.ESM, minify: true, target: "node22", mainFields: ["module", "main"], banner: "import { createRequire } from 'module'; const require = createRequire(import.meta.url);" },
    });
    relay.addToRolePolicy(new iam.PolicyStatement({ actions: ["ssm:GetParameters"], resources: cioParamNames(stage).map((n) => Stack.of(this).formatArn({ service: "ssm", resource: "parameter", resourceName: PARAM_PATH.slice(1) + n })) }));
    relay.addToRolePolicy(new iam.PolicyStatement({
      actions: ["kms:Decrypt"],
      resources: [mail.ssmKeyArn ?? "arn:aws:kms:us-east-1:099705791378:key/6076f65d-76f2-424d-8375-e74257cd5d07"],
      conditions: { StringEquals: { "kms:ViaService": `ssm.${Stack.of(this).region}.amazonaws.com` } },
    }));
    topic.addSubscription(new LambdaSubscription(relay)); // no confirmation step
    // enforceSSL leaves a policy with only a Deny, so CloudWatch needs an explicit Allow (found by the staging proof: "not authorized to perform SNS:Publish").
    topic.addToResourcePolicy(new iam.PolicyStatement({
      actions: ["sns:Publish"],
      principals: [new iam.ServicePrincipal("cloudwatch.amazonaws.com")],
      resources: [topic.topicArn],
      conditions: {
        StringEquals: { "aws:SourceAccount": Stack.of(this).account },
        ArnLike: { "aws:SourceArn": `arn:${Stack.of(this).partition}:cloudwatch:${Stack.of(this).region}:${Stack.of(this).account}:alarm:*` },
      },
    }));
    const action = new SnsAction(topic);
    for (const a of mail.alarms) {
      a.addAlarmAction(action);
      a.addOkAction(action); // the relay mails "RESOLVED"
    }
  }
}

/** 5xx above 1% at a CloudFront distribution for 10 minutes, in windows with enough requests and failures. */
export const edge5xxAlarm = (scope: Construct, id: string, distributionId: string, name = distributionId) => {
  const m = (metricName: string, statistic: string) => new cloudwatch.Metric({ namespace: "AWS/CloudFront", metricName, dimensionsMap: { DistributionId: distributionId, Region: "Global" }, period: Duration.minutes(5), statistic });
  return new cloudwatch.Alarm(scope, id, {
    metric: new cloudwatch.MathExpression({ expression: `IF(n >= ${MIN_REQUESTS} AND n * r / 100 >= ${MIN_ERRORS}, r, 0)`, usingMetrics: { r: m("5xxErrorRate", "Average"), n: m("Requests", "Sum") }, period: Duration.minutes(5), label: "5xx rate" }),
    threshold: 1, evaluationPeriods: 2, comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD, treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    alarmDescription: `${name}: 5xx above 1% for 10 minutes at CloudFront`,
  });
};
