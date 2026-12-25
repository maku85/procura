// Prints a gateway token: `make token AGENT=agent-support` (agent alone) or `make token AGENT=agent-support FOR=alice`.
import { AGENTS, type AgentId, agentToken, delegatedToken } from './keycloak.ts';

const [agent, user] = process.argv.slice(2);
if (!agent || !(agent in AGENTS)) {
  console.error(`usage: node src/token.ts <${Object.keys(AGENTS).join('|')}> [user]`);
  process.exit(1);
}
console.log(
  user ? await delegatedToken(agent as AgentId, user) : await agentToken(agent as AgentId),
);
