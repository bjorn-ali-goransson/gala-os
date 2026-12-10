// The test HTTP server programs' requests go to in wasm-test (node-run's
// `{http_port}`) and in a browser (user/hosthttp_test says what it serves
// and what a program sees of it). `cors`: it allows any page to read its
// answers (Access-Control-Allow-Origin, the preflight a request with its
// own headers asks for), as a browser needs; without, a browser refuses
// them (wasm/js/http.mjs's REFUSED). Node's fetch has no CORS.

import { createServer } from 'node:http';

export async function testServer({ log, cors = true, port = 0 }) {
  const hello = 'hello from the host\n';
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      log(`web: page: test server: ${req.method} ${req.url} (${body.length} body bytes)\n`);
      const allow = cors
        ? {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Headers': '*',
          'Access-Control-Allow-Methods': 'GET, HEAD, POST',
          'Access-Control-Expose-Headers': 'X-Echo',
        }
        : {};
      if (req.method === 'OPTIONS') {
        res.writeHead(cors ? 204 : 405, allow);
        return res.end();
      }
      if (req.url === '/hello') {
        res.writeHead(200, { ...allow, 'Content-Type': 'text/plain', 'Content-Length': hello.length });
        return res.end(req.method === 'HEAD' ? undefined : hello);
      }
      if (req.url === '/echo' && req.method === 'POST') {
        res.writeHead(200, {
          ...allow,
          'Content-Type': 'application/octet-stream',
          'Content-Length': body.length,
          'X-Echo': req.headers['x-test'] ?? '',
        });
        return res.end(body);
      }
      if (req.url === '/redirect') {
        res.writeHead(302, { ...allow, Location: '/hello', 'Content-Length': 0 });
        return res.end();
      }
      res.writeHead(404, { ...allow, 'Content-Type': 'text/plain' });
      return res.end('no such file\n');
    });
  });
  await new Promise((done) => server.listen(port, '127.0.0.1', done));
  return server;
}
