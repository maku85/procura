import { App, Validations } from 'aws-cdk-lib';
import nag from 'cdk-nag'; // CommonJS: default import under Node ESM
import { ProcuraStack } from '../lib/procura-stack.ts';

const app = new App();
new ProcuraStack(app, 'Procura', {
  description: 'procura: identity-aware MCP gateway (deployable, not deployed)',
});
// cdk-nag AwsSolutions pack as a CDK validation plugin: unacknowledged findings fail `cdk synth`.
Validations.of(app).addPlugins(new nag.AwsSolutionsChecks(app, { verbose: true }));
