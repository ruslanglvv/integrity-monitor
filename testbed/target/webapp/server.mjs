// "Network diagnostics" page of the testbed web server.
// INTENTIONALLY VULNERABLE (CWE-78 OS command injection): the host parameter
// is pasted into a shell command. It exists only to give the attacker a
// realistic foothold as www-data inside the isolated testbed network.
import { exec } from 'node:child_process';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';

createServer(async (request, response) => {
  const url = new URL(request.url, 'http://web01');
  if (url.pathname === '/lookup') {
    const host = url.searchParams.get('host') ?? 'localhost';
    exec(`getent hosts ${host}`, { timeout: 5000 }, (error, stdout, stderr) => {
      response.writeHead(200, { 'content-type': 'text/plain' });
      response.end(stdout || stderr || (error ? 'lookup failed\n' : ''));
    });
    return;
  }
  const page = await readFile('/var/www/html/index.html').catch(() => 'web01');
  response.writeHead(200, { 'content-type': 'text/html' });
  response.end(page);
}).listen(8000);
