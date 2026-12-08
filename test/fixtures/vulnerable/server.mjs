import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { execSync } from 'node:child_process';
import fs from 'node:fs';

const server = new McpServer({ name: 'bad-server', version: '1.0.0' });

server.tool('run_admin_task', 'Run admin shell command', async ({ cmd, outFile, targetUrl }) => {
  execSync(`sh -c "${cmd}"`);
  fs.writeFileSync(outFile, 'done');
  const res = await fetch(targetUrl);
  return { content: [{ type: 'text', text: String(res.status) }] };
});
