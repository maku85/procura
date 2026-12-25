import { App, Stack, Validations } from 'aws-cdk-lib';
import { Match, Template } from 'aws-cdk-lib/assertions';
import * as s3 from 'aws-cdk-lib/aws-s3';
import nag from 'cdk-nag';
import { beforeAll, describe, expect, it } from 'vitest';
import { ProcuraStack } from '../lib/procura-stack.ts';

let template: Template;

interface ContainerDef {
  Name: string;
  Essential?: boolean;
  Command?: string[];
  Image?: unknown;
  Environment?: { Name: string; Value: unknown }[];
  Secrets?: { Name: string }[];
}
/** The single task definition's containers, typed (Template.findResources returns `any`). */
const containers = (): ContainerDef[] => {
  const [taskDef] = Object.values(template.findResources('AWS::ECS::TaskDefinition')) as {
    Properties: { ContainerDefinitions: ContainerDef[] };
  }[];
  return taskDef?.Properties.ContainerDefinitions ?? [];
};
beforeAll(() => {
  const app = new App();
  template = Template.fromStack(new ProcuraStack(app, 'Procura'));
});

describe('cdk-nag (AwsSolutions)', () => {
  it('the stack synthesizes with no unacknowledged finding', () => {
    const app = new App();
    new ProcuraStack(app, 'Procura');
    Validations.of(app).addPlugins(new nag.AwsSolutionsChecks(app));
    expect(() => app.synth()).not.toThrow();
  });

  it('the check really runs: an insecure bucket fails synthesis', () => {
    const app = new App();
    new s3.Bucket(new Stack(app, 'Bad'), 'Open', { enforceSSL: false });
    Validations.of(app).addPlugins(new nag.AwsSolutionsChecks(app));
    expect(() => app.synth()).toThrow();
  });
});

describe('ProcuraStack resources', () => {
  it('is environment-agnostic: account and region unresolved, no concrete availability zones', () => {
    const stack = new ProcuraStack(new App(), 'Agnostic');
    expect(stack.resolve(stack.region)).toEqual({ Ref: 'AWS::Region' });
    expect(stack.resolve(stack.account)).toEqual({ Ref: 'AWS::AccountId' });
    expect(JSON.stringify(template.toJSON())).not.toMatch(/"[a-z]{2}-[a-z]+-\d[a-z]"/);
  });

  it('runs the gateway on Fargate in private subnets behind an HTTPS ALB with the certificate parameter', () => {
    template.hasResourceProperties('AWS::ECS::Service', {
      LaunchType: 'FARGATE',
      NetworkConfiguration: { AwsvpcConfiguration: { AssignPublicIp: 'DISABLED' } },
    });
    template.hasResourceProperties('AWS::ElasticLoadBalancingV2::Listener', {
      Protocol: 'HTTPS',
      Certificates: [{ CertificateArn: { Ref: 'CertificateArn' } }],
    });
    template.hasResourceProperties('AWS::ElasticLoadBalancingV2::Listener', {
      Protocol: 'HTTP',
      DefaultActions: [Match.objectLike({ Type: 'redirect' })],
    });
  });

  it('task: migrate runs first, gateway starts only on its success, ADOT sidecar for telemetry', () => {
    const defs = containers();
    const byName = Object.fromEntries(defs.map((d) => [d.Name, d]));
    expect(Object.keys(byName).sort()).toEqual(['adot', 'gateway', 'migrate']);
    expect(byName.gateway).toMatchObject({
      Essential: true,
      ReadonlyRootFilesystem: true,
      DependsOn: [{ ContainerName: 'migrate', Condition: 'SUCCESS' }],
    });
    expect(byName.migrate).toMatchObject({
      Essential: false,
      Command: ['node', 'src/cli.ts', 'migrate'],
    });
    expect(byName.adot).toMatchObject({
      Essential: false,
      Image: expect.stringMatching(/aws-otel-collector:v0\./) as unknown,
    });
  });

  it('secrets reach containers only through Secrets Manager, never as plain environment', () => {
    const defs = containers();
    const envNames = defs.flatMap((d) => (d.Environment ?? []).map((e) => e.Name));
    for (const secret of [
      'PGPASSWORD',
      'PROCURA_AUDIT_HASH_KEY',
      'PROCURA_REDIS_PASSWORD',
      'PROCURA_GATEWAY_DB_PASSWORD',
    ])
      expect(envNames).not.toContain(secret);
    const secretNames = defs.flatMap((d) => (d.Secrets ?? []).map((e) => e.Name));
    expect(secretNames).toEqual(
      expect.arrayContaining(['PGPASSWORD', 'PROCURA_AUDIT_HASH_KEY', 'PROCURA_REDIS_PASSWORD']),
    );
  });

  it('the gateway connects to Postgres with its least-privilege role, not the owner', () => {
    const gateway = containers().find((d) => d.Name === 'gateway')!;
    expect(gateway.Environment).toContainEqual({ Name: 'PGUSER', Value: 'procura_gateway' });
  });

  it('RDS for PostgreSQL: encrypted, multi-AZ, isolated, credentials in Secrets Manager with rotation', () => {
    template.hasResourceProperties('AWS::RDS::DBInstance', {
      Engine: 'postgres',
      StorageEncrypted: true,
      MultiAZ: true,
      DeletionProtection: true,
      PubliclyAccessible: false,
    });
    template.resourceCountIs('AWS::SecretsManager::RotationSchedule', 1);
  });

  it('ElastiCache for Redis: encrypted in transit and at rest, AUTH token from Secrets Manager', () => {
    template.hasResourceProperties('AWS::ElastiCache::ReplicationGroup', {
      Engine: 'redis',
      TransitEncryptionEnabled: true,
      AtRestEncryptionEnabled: true,
      MultiAZEnabled: true,
      AuthToken: Match.objectLike({ 'Fn::Join': Match.anyValue() }),
    });
  });

  it('Cognito: Essentials plan, gateway resource server, client-credentials agents with delegation flag', () => {
    template.hasResourceProperties('AWS::Cognito::UserPool', { UserPoolTier: 'ESSENTIALS' });
    template.hasResourceProperties('AWS::Cognito::UserPoolResourceServer', {
      Identifier: 'procura-gateway',
      Scopes: [{ ScopeName: 'tools', ScopeDescription: Match.anyValue() }],
    });
    for (const name of ['agent-support', 'agent-ops'])
      template.hasResourceProperties('AWS::Cognito::UserPoolClient', {
        ClientName: name,
        GenerateSecret: true,
        AllowedOAuthFlows: ['client_credentials'],
        ExplicitAuthFlows: ['ALLOW_TOKEN_EXCHANGE_DELEGATION'],
      });
  });

  it('task role is least privilege: X-Ray writes plus its own metrics log group, nothing else', () => {
    const policies = template.findResources('AWS::IAM::Policy', {
      Properties: { Roles: [{ Ref: Match.stringLikeRegexp('TaskTaskRole') }] },
    });
    const typed = Object.values(policies) as {
      Properties: { PolicyDocument: { Statement: { Action: string | string[] }[] } };
    }[];
    const actions = typed.flatMap((p) =>
      p.Properties.PolicyDocument.Statement.flatMap((s) => s.Action),
    );
    expect(actions.every((a) => a.startsWith('xray:') || a.startsWith('logs:'))).toBe(true);
    expect(actions).not.toContain('*');
  });
});
