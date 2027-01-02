import { App, Stack } from "aws-cdk-lib";
import { Match, Template } from "aws-cdk-lib/assertions";
import * as cloudwatch from "aws-cdk-lib/aws-cloudwatch";
import * as lambda from "aws-cdk-lib/aws-lambda";
import { describe, expect, it } from "vitest";
import { AccountServiceMonitoring, edge5xxAlarm } from "../monitoring/aws.ts";

type Alarm = { Properties: { MetricName?: string; Metrics?: { Expression?: string }[]; EvaluationPeriods: number; Period?: number; Threshold: number; AlarmDescription: string; AlarmActions?: unknown[]; OKActions?: unknown[] } };
const make = (stage: "staging" | "production", mail = false) => {
  const stack = new Stack(new App({ context: { "aws:cdk:bundling-stacks": [] } }), "T", { env: { account: "099705791378", region: "us-east-1" } });
  const fn = new lambda.Function(stack, "F", { runtime: lambda.Runtime.NODEJS_22_X, handler: "i.h", code: lambda.Code.fromInline("exports.h=1") });
  const down = new cloudwatch.Alarm(stack, "Down", { metric: new cloudwatch.Metric({ namespace: "N", metricName: "Up" }), threshold: 1, evaluationPeriods: 2, alarmDescription: "down" });
  new AccountServiceMonitoring(stack, "M", { stage, functions: [fn], ...(mail ? { mail: { to: "ops@example.com", alarms: [down] } } : {}) });
  edge5xxAlarm(stack, "Edge", "D1");
  return Template.fromStack(stack);
};
const alarms = (t: Template) => Object.values(t.findResources("AWS::CloudWatch::Alarm")) as Alarm[];

describe("AccountServiceMonitoring", () => {
  it("only the alarms named in `mail` mail a person; without them there is no topic and no relay", () => {
    const t = make("production", true);
    t.resourceCountIs("AWS::SNS::Subscription", 1);
    t.hasResourceProperties("AWS::SNS::Subscription", { Protocol: "lambda" }); // never an email subscription: it needs a confirmation click
    const mailing = alarms(t).filter((a) => a.Properties.AlarmActions?.length);
    expect(mailing.map((a) => a.Properties.AlarmDescription)).toEqual(["down"]);
    expect(mailing[0].Properties.OKActions).toHaveLength(1);
    expect(alarms(t).length).toBe(6); // down, errors, throttles, p95, 5xx, edge 5xx: the loop reads them all
    make("production").resourceCountIs("AWS::SNS::Topic", 0);
  });
  it("staging never mails anybody", () => {
    expect(() => make("staging", true)).toThrow(/staging never mails/);
    expect(alarms(make("staging")).flatMap((a) => a.Properties.AlarmActions ?? [])).toEqual([]);
  });
  it("latency and 5xx rates count only windows with enough requests, and a rate needs more than two failures", () => {
    const expr = (d: RegExp) => alarms(make("production")).filter((a) => d.test(a.Properties.AlarmDescription)).map((a) => a.Properties.Metrics!.find((m) => m.Expression)!.Expression);
    expect(expr(/p95 latency above 800 ms/)).toEqual(["IF(c >= 50, p, 0)"]);
    expect(expr(/^5xx above 1%/)).toEqual(["IF(n >= 50 AND e >= 3, 100 * e / n, 0)"]);
    expect(expr(/at CloudFront/)).toEqual(["IF(n >= 50 AND n * r / 100 >= 3, r, 0)"]);
  });
  it("the relay reads only the account Customer.io key for its own stage", () => {
    const t = make("production", true);
    const stmts = (Object.values(t.findResources("AWS::IAM::Policy")) as { Properties: { PolicyDocument: { Statement: { Action: string | string[]; Resource: unknown; Condition?: unknown }[] } } }[]).flatMap((p) => p.Properties.PolicyDocument.Statement);
    const ssm = stmts.filter((s) => [s.Action].flat().some((x) => x.startsWith("ssm:")));
    expect(ssm.flatMap((s) => [s.Action].flat())).toEqual(["ssm:GetParameters"]);
    const res = ssm.flatMap((s) => [s.Resource].flat()).map((r) => (typeof r === "string" ? r : (r as { "Fn::Join": [string, unknown[]] })["Fn::Join"][1].map((x) => (typeof x === "string" ? x : "aws")).join("")));
    expect(res.sort()).toEqual([`arn:aws:ssm:us-east-1:099705791378:parameter/openentity/account/cio_app_api_key`, `arn:aws:ssm:us-east-1:099705791378:parameter/openentity/account/cio_app_api_key_prod`].sort());
    const all = JSON.stringify(stmts);
    expect(all).not.toContain("openentity/app"); // the account service never reads the registry's secret
    expect(all).not.toContain("cio_app_api_key_staging");
    expect(all).not.toContain("*");
    expect(stmts.find((s) => [s.Action].flat().includes("kms:Decrypt"))).toMatchObject({ Condition: { StringEquals: { "kms:ViaService": "ssm.us-east-1.amazonaws.com" } } });
  });
  it("lets CloudWatch publish to the topic (the SSL-only policy has no Allow by itself)", () => {
    make("production", true).hasResourceProperties("AWS::SNS::TopicPolicy", { PolicyDocument: { Statement: Match.arrayWith([Match.objectLike({ Effect: "Allow", Principal: { Service: "cloudwatch.amazonaws.com" }, Action: "sns:Publish" })]) } });
  });
  it("creates no canaries", () => make("production", true).resourceCountIs("AWS::Synthetics::Canary", 0));
});
