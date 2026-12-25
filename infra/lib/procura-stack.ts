import { fileURLToPath } from 'node:url';
import {
  Aws,
  CfnOutput,
  CfnParameter,
  Duration,
  RemovalPolicy,
  Stack,
  type StackProps,
  Validations,
} from 'aws-cdk-lib';
import * as cognito from 'aws-cdk-lib/aws-cognito';
import * as ec2 from 'aws-cdk-lib/aws-ec2';
import { Platform } from 'aws-cdk-lib/aws-ecr-assets';
import * as ecs from 'aws-cdk-lib/aws-ecs';
import * as elasticache from 'aws-cdk-lib/aws-elasticache';
import * as elbv2 from 'aws-cdk-lib/aws-elasticloadbalancingv2';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as rds from 'aws-cdk-lib/aws-rds';
import * as s3 from 'aws-cdk-lib/aws-s3';
import * as secretsmanager from 'aws-cdk-lib/aws-secretsmanager';
import { FactName } from 'aws-cdk-lib/region-info';
import type { Construct } from 'constructs';

const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));
const DB_PORT = 5433; // non-default ports: AwsSolutions-RDS11 / AEC5
const REDIS_PORT = 6380;
const ADOT_IMAGE = 'public.ecr.aws/aws-observability/aws-otel-collector:v0.51.0';

/** ADOT collector: OTLP from the gateway on localhost → X-Ray (traces) and CloudWatch EMF (metrics). */
const ADOT_CONFIG = `
receivers:
  otlp:
    protocols:
      http: { endpoint: 127.0.0.1:4318 }
processors:
  batch: {}
exporters:
  awsxray: {}
  awsemf:
    namespace: procura
    log_group_name: /procura/metrics
service:
  pipelines:
    traces: { receivers: [otlp], processors: [batch], exporters: [awsxray] }
    metrics: { receivers: [otlp], processors: [batch], exporters: [awsemf] }
`;

/**
 * procura on AWS. Environment-agnostic (no context lookups): `cdk synth` needs no credentials.
 * Synthesized and checked with cdk-nag in CI; not deployed.
 */
export class ProcuraStack extends Stack {
  constructor(scope: Construct, id: string, props?: StackProps) {
    super(scope, id, props);

    const certificateArn = new CfnParameter(this, 'CertificateArn', {
      description: 'ACM certificate ARN for the HTTPS listener (placeholder until deployed)',
      default:
        'arn:aws:acm:us-east-1:111111111111:certificate/00000000-0000-0000-0000-000000000000',
    });
    const publicHost = new CfnParameter(this, 'PublicHostName', {
      description: 'DNS name clients use for the gateway (Host header allowlist and resource URL)',
      default: 'procura.example.com',
    });
    const upstreamUrl = new CfnParameter(this, 'UpstreamUrl', {
      description: 'Streamable HTTP URL of the upstream MCP server exposed as `tools__*`',
      default: 'https://mcp.internal.example.com/mcp',
    });

    // --- Network -------------------------------------------------------------------------------------------
    const vpc = new ec2.Vpc(this, 'Vpc', {
      maxAzs: 2,
      natGateways: 1,
      subnetConfiguration: [
        { name: 'public', subnetType: ec2.SubnetType.PUBLIC },
        { name: 'app', subnetType: ec2.SubnetType.PRIVATE_WITH_EGRESS },
        { name: 'data', subnetType: ec2.SubnetType.PRIVATE_ISOLATED },
      ],
      flowLogs: { all: { trafficType: ec2.FlowLogTrafficType.ALL } },
    });
    const albSg = new ec2.SecurityGroup(this, 'AlbSg', { vpc, description: 'procura ALB' });
    albSg.addIngressRule(ec2.Peer.anyIpv4(), ec2.Port.tcp(443), 'HTTPS from clients');
    albSg.addIngressRule(ec2.Peer.anyIpv4(), ec2.Port.tcp(80), 'HTTP, redirected to HTTPS');
    const appSg = new ec2.SecurityGroup(this, 'AppSg', {
      vpc,
      description: 'procura gateway tasks',
    });
    appSg.addIngressRule(albSg, ec2.Port.tcp(3000), 'from the ALB only');
    const dbSg = new ec2.SecurityGroup(this, 'DbSg', {
      vpc,
      description: 'procura audit database',
    });
    dbSg.addIngressRule(appSg, ec2.Port.tcp(DB_PORT), 'from gateway tasks only');
    const redisSg = new ec2.SecurityGroup(this, 'RedisSg', {
      vpc,
      description: 'procura quota store',
    });
    redisSg.addIngressRule(appSg, ec2.Port.tcp(REDIS_PORT), 'from gateway tasks only');

    // --- Identity: Cognito (the gateway accepts any OIDC issuer; this is the AWS-native one) ---------------
    const userPool = new cognito.UserPool(this, 'UserPool', {
      featurePlan: cognito.FeaturePlan.ESSENTIALS, // token exchange needs Essentials or Plus
      selfSignUpEnabled: false,
      signInAliases: { username: true, email: true },
      mfa: cognito.Mfa.REQUIRED,
      mfaSecondFactor: { otp: true, sms: false },
      passwordPolicy: {
        minLength: 14,
        requireDigits: true,
        requireLowercase: true,
        requireUppercase: true,
        requireSymbols: true,
      },
      accountRecovery: cognito.AccountRecovery.EMAIL_ONLY,
      deletionProtection: true,
      removalPolicy: RemovalPolicy.RETAIN,
    });
    userPool.addDomain('Domain', { cognitoDomain: { domainPrefix: `procura-${Aws.ACCOUNT_ID}` } });
    const toolsScope = new cognito.ResourceServerScope({
      scopeName: 'tools',
      scopeDescription: 'call tools through procura',
    });
    const resourceServer = userPool.addResourceServer('Gateway', {
      identifier: 'procura-gateway',
      scopes: [toolsScope],
    });

    const agentClient = (name: string) => {
      const client = userPool.addClient(name, {
        userPoolClientName: name,
        generateSecret: true,
        oAuth: {
          flows: { clientCredentials: true },
          scopes: [cognito.OAuthScope.resourceServer(resourceServer, toolsScope)],
        },
        accessTokenValidity: Duration.minutes(15),
      });
      // Token exchange with an actor token (delegation: issues `act`). CDK 2.278 has no L2 support, but
      // CloudFormation accepts the value. Unverified: whether Cognito allows it next to client_credentials.
      const cfnClient = client.node.defaultChild as cognito.CfnUserPoolClient;
      cfnClient.addPropertyOverride('ExplicitAuthFlows', ['ALLOW_TOKEN_EXCHANGE_DELEGATION']);
      Validations.of(cfnClient).acknowledge({
        id: 'CloudFormation-Validate::W3030',
        reason:
          'ALLOW_TOKEN_EXCHANGE_DELEGATION is documented for AWS::Cognito::UserPoolClient (Nov 2026) but missing from the schema bundled with this CDK version. Unverified until deployed.',
      });
      return client;
    };
    const agentSupport = agentClient('agent-support');
    const agentOps = agentClient('agent-ops');

    // --- Secrets -------------------------------------------------------------------------------------------
    const generated = (id: string, description: string) =>
      new secretsmanager.Secret(this, id, {
        description,
        generateSecretString: { passwordLength: 40, excludePunctuation: true },
      });
    const gatewayDbPassword = generated(
      'GatewayDbPassword',
      'procura_gateway DB role (INSERT+SELECT on audit_events)',
    );
    const auditorDbPassword = generated(
      'AuditorDbPassword',
      'procura_auditor DB role (SELECT only)',
    );
    const auditHashKey = generated('AuditHashKey', 'HMAC key for audited tool inputs');
    const redisToken = generated('RedisAuthToken', 'ElastiCache AUTH token');

    // --- Audit store: RDS for PostgreSQL --------------------------------------------------------------------
    const db = new rds.DatabaseInstance(this, 'AuditDb', {
      engine: rds.DatabaseInstanceEngine.postgres({ version: rds.PostgresEngineVersion.VER_17_9 }),
      instanceType: ec2.InstanceType.of(ec2.InstanceClass.T4G, ec2.InstanceSize.MEDIUM),
      vpc,
      vpcSubnets: { subnetType: ec2.SubnetType.PRIVATE_ISOLATED },
      securityGroups: [dbSg],
      port: DB_PORT,
      databaseName: 'procura',
      credentials: rds.Credentials.fromGeneratedSecret('procura_owner'),
      storageEncrypted: true,
      multiAz: true,
      iamAuthentication: true,
      deletionProtection: true,
      backupRetention: Duration.days(14),
      cloudwatchLogsExports: ['postgresql'],
      removalPolicy: RemovalPolicy.SNAPSHOT,
    });
    db.addRotationSingleUser();
    const dbSecret = db.secret;
    if (!dbSecret) throw new Error('fromGeneratedSecret always creates a secret');

    // --- Quota store: ElastiCache for Redis ------------------------------------------------------------------
    const redisSubnets = new elasticache.CfnSubnetGroup(this, 'RedisSubnets', {
      description: 'procura quota store',
      subnetIds: vpc.selectSubnets({ subnetType: ec2.SubnetType.PRIVATE_ISOLATED }).subnetIds,
    });
    const redis = new elasticache.CfnReplicationGroup(this, 'Redis', {
      replicationGroupDescription: 'procura quota counters',
      engine: 'redis',
      engineVersion: '7.1',
      cacheNodeType: 'cache.t4g.small',
      numCacheClusters: 2,
      automaticFailoverEnabled: true,
      multiAzEnabled: true,
      port: REDIS_PORT,
      cacheSubnetGroupName: redisSubnets.ref,
      securityGroupIds: [redisSg.securityGroupId],
      atRestEncryptionEnabled: true,
      transitEncryptionEnabled: true,
      authToken: redisToken.secretValue.unsafeUnwrap(), // CloudFormation dynamic reference, resolved at deploy
    });

    // --- Gateway: ECS Fargate behind an ALB -----------------------------------------------------------------
    const cluster = new ecs.Cluster(this, 'Cluster', {
      vpc,
      containerInsightsV2: ecs.ContainerInsights.ENABLED,
    });
    const logGroup = new logs.LogGroup(this, 'Logs', {
      retention: logs.RetentionDays.THREE_MONTHS,
    });
    const metricsLogGroup = new logs.LogGroup(this, 'MetricsLogs', {
      logGroupName: '/procura/metrics',
      retention: logs.RetentionDays.THREE_MONTHS,
    });
    const taskDef = new ecs.FargateTaskDefinition(this, 'Task', {
      cpu: 512,
      memoryLimitMiB: 1024,
      runtimePlatform: {
        cpuArchitecture: ecs.CpuArchitecture.ARM64,
        operatingSystemFamily: ecs.OperatingSystemFamily.LINUX,
      },
    });
    // Least privilege for the task role: write traces to X-Ray, metrics to its own log group. Nothing else.
    taskDef.taskRole.addToPrincipalPolicy(
      new iam.PolicyStatement({
        actions: [
          'xray:PutTraceSegments',
          'xray:PutTelemetryRecords',
          'xray:GetSamplingRules',
          'xray:GetSamplingTargets',
        ],
        resources: ['*'],
      }),
    );
    metricsLogGroup.grantWrite(taskDef.taskRole);

    const image = ecs.ContainerImage.fromAsset(REPO_ROOT, {
      file: 'deploy/aws/Dockerfile',
      platform: Platform.LINUX_ARM64,
    });
    const pg = {
      PGHOST: db.dbInstanceEndpointAddress,
      PGPORT: String(DB_PORT),
      PGDATABASE: 'procura',
      PGSSLMODE: 'require',
    };
    const logging = (prefix: string) => ecs.LogDrivers.awsLogs({ logGroup, streamPrefix: prefix });

    // Runs the idempotent migrations as the DB owner, then exits; the gateway starts only if it succeeded.
    const migrate = taskDef.addContainer('migrate', {
      image,
      command: ['node', 'src/cli.ts', 'migrate'],
      essential: false,
      environment: pg,
      secrets: {
        PGUSER: ecs.Secret.fromSecretsManager(dbSecret, 'username'),
        PGPASSWORD: ecs.Secret.fromSecretsManager(dbSecret, 'password'),
        PROCURA_GATEWAY_DB_PASSWORD: ecs.Secret.fromSecretsManager(gatewayDbPassword),
        PROCURA_AUDITOR_DB_PASSWORD: ecs.Secret.fromSecretsManager(auditorDbPassword),
      },
      logging: logging('migrate'),
    });

    const gateway = taskDef.addContainer('gateway', {
      image,
      essential: true,
      portMappings: [{ containerPort: 3000 }],
      environment: {
        ...pg,
        PGUSER: 'procura_gateway',
        PROCURA_PUBLIC_HOST: publicHost.valueAsString,
        PROCURA_ISSUER: userPool.userPoolProviderUrl,
        PROCURA_UPSTREAM_URL: upstreamUrl.valueAsString,
        PROCURA_REDIS_URL: `rediss://${redis.attrPrimaryEndPointAddress}:${REDIS_PORT}`,
        AGENT_SUPPORT_CLIENT_ID: agentSupport.userPoolClientId,
        AGENT_OPS_CLIENT_ID: agentOps.userPoolClientId,
        OTEL_EXPORTER_OTLP_ENDPOINT: 'http://127.0.0.1:4318',
        OTEL_SERVICE_NAME: 'procura-gateway',
      },
      secrets: {
        PGPASSWORD: ecs.Secret.fromSecretsManager(gatewayDbPassword),
        PROCURA_AUDIT_HASH_KEY: ecs.Secret.fromSecretsManager(auditHashKey),
        PROCURA_REDIS_PASSWORD: ecs.Secret.fromSecretsManager(redisToken),
      },
      healthCheck: {
        command: ['CMD-SHELL', 'wget -qO- http://127.0.0.1:3000/healthz || exit 1'],
        startPeriod: Duration.seconds(30),
      },
      readonlyRootFilesystem: true,
      logging: logging('gateway'),
    });
    gateway.addContainerDependencies({
      container: migrate,
      condition: ecs.ContainerDependencyCondition.SUCCESS,
    });

    taskDef.addContainer('adot', {
      image: ecs.ContainerImage.fromRegistry(ADOT_IMAGE),
      essential: false, // losing telemetry must not take the gateway down
      environment: { AOT_CONFIG_CONTENT: ADOT_CONFIG },
      logging: logging('adot'),
    });

    const service = new ecs.FargateService(this, 'Service', {
      cluster,
      taskDefinition: taskDef,
      desiredCount: 2,
      securityGroups: [appSg],
      vpcSubnets: { subnetType: ec2.SubnetType.PRIVATE_WITH_EGRESS },
      assignPublicIp: false,
      circuitBreaker: { rollback: true },
      minHealthyPercent: 100, // never drop below the desired count during deployments
      maxHealthyPercent: 200,
    });

    const accessLogs = new s3.Bucket(this, 'AlbAccessLogs', {
      encryption: s3.BucketEncryption.S3_MANAGED, // ALB access logs do not support SSE-KMS
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      enforceSSL: true,
      lifecycleRules: [{ expiration: Duration.days(90) }],
      removalPolicy: RemovalPolicy.RETAIN,
    });
    const alb = new elbv2.ApplicationLoadBalancer(this, 'Alb', {
      vpc,
      internetFacing: true,
      securityGroup: albSg,
      vpcSubnets: { subnetType: ec2.SubnetType.PUBLIC },
      dropInvalidHeaderFields: true,
    });
    // logAccessLogs() needs a concrete region (the ELB account differs per region). Env-agnostic instead: the
    // account comes from a CfnMapping resolved on AWS::Region at deploy time. Regions newer than Aug 2022 have no
    // ELB account in the mapping (they use a service principal) and would fail to deploy: known limit.
    alb.setAttribute('access_logs.s3.enabled', 'true');
    alb.setAttribute('access_logs.s3.bucket', accessLogs.bucketName);
    accessLogs.addToResourcePolicy(
      new iam.PolicyStatement({
        actions: ['s3:PutObject'],
        principals: [new iam.AccountPrincipal(this.regionalFact(FactName.ELBV2_ACCOUNT))],
        resources: [accessLogs.arnForObjects(`AWSLogs/${Aws.ACCOUNT_ID}/*`)],
      }),
    );
    alb.node.addDependency(accessLogs);
    alb.addListener('Http', {
      port: 80,
      defaultAction: elbv2.ListenerAction.redirect({
        protocol: 'HTTPS',
        port: '443',
        permanent: true,
      }),
    });
    const https = alb.addListener('Https', {
      port: 443,
      certificates: [elbv2.ListenerCertificate.fromArn(certificateArn.valueAsString)],
      sslPolicy: elbv2.SslPolicy.RECOMMENDED_TLS,
    });
    https.addTargets('Gateway', {
      port: 3000,
      protocol: elbv2.ApplicationProtocol.HTTP,
      targets: [service.loadBalancerTarget({ containerName: 'gateway', containerPort: 3000 })],
      healthCheck: { path: '/healthz', healthyHttpCodes: '200' },
      deregistrationDelay: Duration.seconds(30),
    });

    new CfnOutput(this, 'GatewayUrl', { value: `https://${publicHost.valueAsString}/mcp` });
    new CfnOutput(this, 'LoadBalancerDns', { value: alb.loadBalancerDnsName });
    new CfnOutput(this, 'Issuer', { value: userPool.userPoolProviderUrl });
    new CfnOutput(this, 'AgentSupportClientId', { value: agentSupport.userPoolClientId });
    new CfnOutput(this, 'AgentOpsClientId', { value: agentOps.userPoolClientId });

    this.suppressions(
      accessLogs,
      taskDef,
      [gatewayDbPassword, auditorDbPassword, auditHashKey, redisToken],
      userPool,
    );
  }

  /** Every cdk-nag finding we do not fix, with the reason (cdk-nag 3: CDK-native acknowledgements). */
  private suppressions(
    accessLogs: s3.Bucket,
    taskDef: ecs.FargateTaskDefinition,
    staticSecrets: secretsmanager.Secret[],
    userPool: cognito.UserPool,
  ) {
    Validations.of(accessLogs).acknowledge({
      id: 'AwsSolutions-S1',
      reason: 'This bucket is the access-log destination; logging it to itself would loop.',
    });
    Validations.of(taskDef).acknowledge({
      id: 'AwsSolutions-IAM5[Resource::*]',
      reason:
        'X-Ray trace and sampling APIs do not support resource-level permissions (resource must be *).',
    });
    Validations.of(taskDef).acknowledge({
      id: 'AwsSolutions-ECS2',
      reason:
        'Only non-secret settings are plain environment variables; every secret comes from Secrets Manager.',
    });
    for (const secret of staticSecrets)
      Validations.of(secret).acknowledge({
        id: 'AwsSolutions-SMG4',
        reason:
          'Rotated by redeploying: the migrate container sets DB role passwords at task start, so rotating the secret alone would desynchronize running tasks.',
      });
    Validations.of(userPool).acknowledge({
      id: 'AwsSolutions-COG8',
      reason:
        'Plus plan (threat protection) is a cost decision for the deployer; agents use client credentials, not passwords. Essentials is the minimum for token exchange.',
    });
    Validations.of(userPool).acknowledge({
      id: 'AwsSolutions-COG3',
      reason:
        'Threat protection (formerly advanced security) needs the Plus plan; agents use client credentials, not passwords.',
    });
    Validations.of(this).acknowledge({
      id: 'AwsSolutions-EC23',
      reason:
        'The public ALB must accept HTTPS (and HTTP, redirected) from any client; tasks only accept the ALB.',
    });
  }
}
