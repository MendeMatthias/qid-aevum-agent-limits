#!/usr/bin/env node
// Dev helper: forwards JSON-RPC from http://127.0.0.1:8545 to the Aevum testnet RPC, resolving the
// host through 1.1.1.1. Only needed on networks whose DNS resolver fails for *.qday.info.
//   node tools/rpc-proxy.mjs [port]   then use AEVUM_RPC=http://127.0.0.1:8545
import http from 'node:http';
import https from 'node:https';
import dns from 'node:dns';

const TARGET = 'rpc-test.qday.info';
const resolver = new dns.Resolver();
resolver.setServers(['1.1.1.1', '8.8.8.8']);
const lookup = (host, opts, cb) =>
  resolver.resolve4(host, (err, addrs) => (err ? cb(err) : opts?.all ? cb(null, addrs.map((a) => ({ address: a, family: 4 }))) : cb(null, addrs[0], 4)));
const agent = new https.Agent({ keepAlive: true, lookup });

http
  .createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      const up = https.request(
        { host: TARGET, path: '/', method: 'POST', agent, headers: { 'content-type': 'application/json', 'content-length': body.length } },
        (r) => {
          res.writeHead(r.statusCode ?? 502, { 'content-type': 'application/json' });
          r.pipe(res);
        },
      );
      up.on('error', (e) => {
        res.writeHead(502);
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32000, message: 'proxy: ' + e.message } }));
      });
      up.end(body);
    });
  })
  .listen(Number(process.argv[2] ?? 8545), '127.0.0.1', () => console.log('rpc proxy on 127.0.0.1:' + (process.argv[2] ?? 8545)));
