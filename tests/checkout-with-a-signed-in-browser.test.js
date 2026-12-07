'use strict';

/*
 * An order is anonymous, even from a browser that happens to be signed in.
 *
 * Reported from the customer payment page: "Checkout failed (403): Your
 * session security token is missing or expired. Refresh and try again."
 *
 * Nothing about placing an order uses a login. The storefront is reached by a
 * phone that has no credentials, and every write on it is proved by the shop's
 * public address or by the order token on the customer's own screen - the
 * controller never reads req.cookies or req.session. The CSRF middleware could
 * not know that: it saw the shopkeeper's own login cookie (they had the admin
 * app open in the same browser), demanded a reflected token that no ordering
 * page has ever sent, and refused the order.
 *
 * These pin the way out: the storefront is skipped, and every other write in
 * that same browser is still refused without its token.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createRequire } = require('node:module');
const { once } = require('node:events');

const apiRequire = createRequire(path.join(__dirname, '../api/package.json'));
const express = apiRequire('express');
const jwt = apiRequire('jsonwebtoken');

// Only local fixture credentials; no application server or database is used.
process.env.JWT_SECRET = 'checkout-signed-in-test-secret';
delete process.env.CSRF_SECRET;
const csrf = require('../api/src/middleware/csrf');

const read = (file) =>
  fs.readFileSync(path.join(__dirname, '..', file), 'utf8').replace(/\r\n/g, '\n');

const LIVE = jwt.sign({ id: 'u1' }, process.env.JWT_SECRET, { expiresIn: '1h' });

/**
 * A server wired exactly as app.js wires the guard, with two writes: one on
 * the anonymous storefront and one ordinary API write to compare against.
 */
async function shop(t) {
  const app = express();
  app.use(apiRequire('cookie-parser')());
  app.use(express.json());
  app.use((req, res, next) =>
    csrf.isAnonymousStorefront(req.path) ? next() : csrf.protect(req, res, next)
  );
  app.post('/api/online-ordering/:store/orders', (req, res) =>
    res.json({ type: 'success', store: req.params.store })
  );
  app.post('/online-ordering/:store/orders', (req, res) =>
    res.json({ type: 'success', store: req.params.store })
  );
  app.post('/api/items', (_req, res) => res.json({ type: 'success' }));

  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  return 'http://127.0.0.1:' + server.address().port;
}

const signedIn = () => ({
  method: 'POST',
  headers: { 'Content-Type': 'application/json', Cookie: 'jwt=' + LIVE },
  body: JSON.stringify({ items: [{ item_id: 'i1', item_quantity: 1 }] }),
});

test('the storefront takes an order from a browser that is also signed in', async (t) => {
  const base = await shop(t);
  const answer = await fetch(base + '/api/online-ordering/5KX6G/orders', signedIn());
  const body = await answer.json();

  assert.equal(answer.status, 200, 'checkout was refused with ' + answer.status);
  assert.equal(body.type, 'success');
});

test('the storefront is the same write at both mount points', async (t) => {
  const base = await shop(t);
  const answer = await fetch(base + '/online-ordering/5KX6G/orders', signedIn());
  assert.equal(answer.status, 200);
});

test('an ordinary write in that same browser still needs its token', async (t) => {
  const base = await shop(t);
  const answer = await fetch(base + '/api/items', signedIn());
  const body = await answer.json();

  assert.equal(answer.status, 403, 'the exemption reached an endpoint that does use the login');
  assert.match(body.message, /missing or expired/);
});

test('only the storefront is exempt - a lookalike path is not', async (t) => {
  const base = await shop(t);
  for (const path of ['/api/online-orderingx/1/orders', '/api/x/online-ordering/1/orders', '/api/items']) {
    assert.equal(csrf.isAnonymousStorefront(path), false, path + ' should not be exempt');
  }
  assert.equal(csrf.isAnonymousStorefront('/api/online-ordering/5KX6G/orders'), true);
  assert.equal(csrf.isAnonymousStorefront('/api/online-ordering'), true);
});

test('app.js mounts the guard rather than the bare middleware', () => {
  /* The unit above passes on its own copy of the wiring; this is what keeps
     the application from drifting back to `app.use(csrfProtect)`. */
  const app = read('api/app.js');
  assert.match(app, /isAnonymousStorefront\(req\.path\)/, 'app.js no longer consults the exemption');
  assert.ok(!/^app\.use\(csrfProtect\);$/m.test(app), 'app.js is back to refusing every signed-in checkout');
});
