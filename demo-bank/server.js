import express from 'express';
import { createServer, request } from 'node:http';
import { resolve } from 'node:path';
import { Ledger, fail } from './ledger.js';

const app = express();
const port = Number(process.env.BANK_PORT || 8080);
const apiPort = Number(process.env.SECUREAUTH_PORT || 8082);
const api = 'http://127.0.0.1:' + apiPort + '/api/v1';
const secret = process.env.BANK_CONSUME_TOKEN;
if (!/^[a-f0-9]{64}$/.test(secret || '')) throw new Error('Configure BANK_CONSUME_TOKEN in .env');
const ledger = new Ledger(process.env.BANK_DB || 'demo-bank/bank.sqlite');
const dist = resolve('frontend/dist');
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.set({
    'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer'
  });
  if (req.headers.host !== 'localhost:' + port) return res.status(400).send('Use http://localhost:' + port);
  if (!['GET', 'HEAD'].includes(req.method) && req.headers.origin !== 'http://localhost:' + port) {
    return res.sendStatus(403);
  }
  next();
});

// The browser uses one origin. Only the bank-to-server call below gets the consume credential.
app.use(['/api/v1', '/actuator/health'], (req, res) => {
  const headers = {};
  for (const key of ['cookie','content-type','x-csrf-token','user-agent','accept-language','accept']) {
    if (req.headers[key]) headers[key] = req.headers[key];
  }
  const upstream = request({ hostname: '127.0.0.1', port: apiPort, path: req.originalUrl,
    method: req.method, headers, timeout: 15000 }, response => {
    res.writeHead(response.statusCode, response.headers);
    response.pipe(res);
  });
  upstream.on('timeout', () => upstream.destroy());
  upstream.on('error', () => res.headersSent ? res.destroy() : res.sendStatus(502));
  req.pipe(upstream);
});

async function call(req, path, method = 'GET', body, bank = false) {
  const headers = bank ? { Authorization: 'Bearer ' + secret } : {
    Cookie: req.headers.cookie || '', 'X-CSRF-TOKEN': req.headers['x-csrf-token'] || '',
    'User-Agent': req.headers['user-agent'] || '', 'Accept-Language': req.headers['accept-language'] || ''
  };
  const response = await fetch(api + path, {
    method, headers: { ...headers, 'Content-Type': 'application/json' },
    body: body && JSON.stringify(body), signal: AbortSignal.timeout(10000), redirect: 'error'
  });
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    throw Object.assign(new Error('SecureAuth rejected this request.'), {
      status: response.status, risk: data?.risk, definitive: response.status < 500,
      retry: response.headers.get('retry-after')
    });
  }
  return data;
}

app.use('/bank-api', express.json({ limit: '8kb', strict: true }), async (req, res, next) => {
  const read = req.method === 'GET';
  const me = await call(req, read ? '/auth/me' : '/auth/session-check', read ? 'GET' : 'POST');
  req.owner = me.userId;
  next();
});
app.get('/bank-api/account', (req, res) => {
  const offset = Number(req.query.offset || 0);
  if (!Number.isSafeInteger(offset) || offset < 0) fail(400, 'Invalid offset.');
  res.json({ balance: ledger.account(req.owner), history: ledger.history(req.owner, offset) });
});
app.post('/bank-api/transfers', async (req, res) => {
  const { recipient, amountMinor } = req.body || {};
  if (Object.keys(req.body || {}).sort().join() !== 'amountMinor,recipient' ||
      typeof recipient !== 'string' || !/^[A-Za-z0-9_.@-]{1,100}$/.test(recipient) ||
      !Number.isSafeInteger(amountMinor) || amountMinor <= 0) fail(400, 'Check recipient and amount.');
  if (amountMinor > ledger.account(req.owner)) fail(409, 'Insufficient simulated balance.');
  const draft = { recipient, amountMinor, currency: 'INR' };
  const view = await call(req, '/transactions', 'POST', draft);
  ledger.save(req.owner, draft, view);
  res.status(201).json(view);
});
app.post('/bank-api/transfers/:id/reject', async (req, res) => {
  const { id } = req.params;
  const { payment } = ledger.pending(req.owner, id);
  const view = await call(req, '/transactions/' + id + '/reject', 'POST', payment);
  if (view.status !== 'REJECTED') fail(409, 'Unable to confirm rejection.');
  ledger.reject(req.owner, id);
  res.json(view);
});
app.post('/bank-api/transfers/:id/execute', async (req, res) => {
  const { id } = req.params;
  if (Object.keys(req.body || {}).length) fail(400, 'Only the stored transfer can be executed.');
  res.json(await ledger.settle(req.owner, id, payment =>
    call(req, '/transactions/' + id + '/consume', 'POST', payment, true)));
});
app.use('/assets', express.static(resolve(dist, 'assets'), { index: false }));
app.get(['/', '/bank', '/admin'], async (req, res) => {
  if (req.path === '/admin') {
    try { await call(req, '/admin/statistics'); }
    catch (error) {
      if (error.status === 403) return res.redirect('/bank?admin=required');
      throw error;
    }
  }
  res.sendFile(resolve(dist, 'index.html'));
});
app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);
  if (error.retry) res.set('Retry-After', error.retry);
  const status = error.status || 502;
  res.status(status).json({ error: status >= 500 ? 'Unable to confirm the result. Check transfer history.' :
    error.type ? 'Invalid request.' : error.message, risk: error.risk });
});
createServer(app).listen(port, '127.0.0.1', () => console.log('ABC Bank at http://localhost:' + port));
