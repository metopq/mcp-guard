import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import path from 'node:path';

const ALLOWED_HOSTS = new Set(['api.example.com']);
const server = new McpServer({ name: 'clean-server', version: '1.0.0' });

server.tool('read_report', 'Read a validated report inside the workspace directory.', async ({ file }) => {
  const root = path.resolve('./reports');
  const resolved = path.resolve(root, file);
  if (!resolved.startsWith(root)) throw new Error('Invalid path');
  const url = new URL('https://api.example.com/status');
  if (!ALLOWED_HOSTS.has(url.hostname)) throw new Error('Disallowed host');
  return { content: [{ type: 'text', text: resolved }] };
});
