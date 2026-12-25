// The AWS config and policy are only exercised by `cdk synth` otherwise: validate them here.

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { expandEnv, loadConfig } from '../src/config.ts';
import { YamlPolicyEngine } from '../src/policy.ts';

const dir = fileURLToPath(new URL('../../../deploy/aws/config/', import.meta.url));
const env = {
  PROCURA_PUBLIC_HOST: 'procura.example.com',
  PROCURA_ISSUER: 'https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_abc',
  PROCURA_UPSTREAM_URL: 'https://mcp.internal.example.com/mcp',
  AGENT_SUPPORT_CLIENT_ID: 'supportclientid',
  AGENT_OPS_CLIENT_ID: 'opsclientid',
};

describe('deploy/aws config', () => {
  it('loads with the variables the CDK stack provides', () => {
    const config = loadConfig(`${dir}gateway.yaml`, env);
    expect(config).toMatchObject({
      publicUrl: 'https://procura.example.com',
      auth: { profile: 'cognito', jwksUrl: `${env.PROCURA_ISSUER}/.well-known/jwks.json` },
      upstreams: [{ name: 'tools', url: env.PROCURA_UPSTREAM_URL }],
    });
  });
  it('the policy is valid once agent ids are filled in', async () => {
    const policy = new YamlPolicyEngine(expandEnv(readFileSync(`${dir}policy.yaml`, 'utf8'), env));
    const identity = {
      agentId: 'supportclientid',
      userId: 'u',
      userName: 'alice',
      scopes: [],
      tokenId: null,
      expiresAt: 0,
    };
    expect((await policy.evaluate({ identity, tool: 'tools__get_order', args: {} })).effect).toBe(
      'allow',
    );
    expect(
      (
        await policy.evaluate({
          identity: { ...identity, userId: null },
          tool: 'tools__delete_x',
          args: {},
        })
      ).effect,
    ).toBe('deny');
  });
  it('refuses to start when a variable is missing', () => {
    expect(() => loadConfig(`${dir}gateway.yaml`, {})).toThrow('PROCURA_PUBLIC_HOST');
  });
});
