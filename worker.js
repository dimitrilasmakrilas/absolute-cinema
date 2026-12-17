// Cloudflare Worker: lease service with proof-of-work gated endpoints (Durable Object storage)
//
// Setup:
//   1. Secret:  npx wrangler secret put HMAC_SECRET   (long random string, 32+ chars)
//   2. Deploy with wrangler (Durable Object classes can't be created from the dashboard editor)
//
// wrangler.toml:
//   name = "lease-worker"
//   main = "worker.js"
//   compatibility_date = "2024-09-01"
//
//   [[durable_objects.bindings]]
//   name = "LEASE_STORE"
//   class_name = "LeaseStore"
//
//   [[migrations]]
//   tag = "v1"
//   new_sqlite_classes = ["LeaseStore"]
//
// Where things run:
//   Worker (edge, parallel):  JSON parsing, HMAC signing/verification, PoW hash check, binding check
//   LeaseStore (one DO):      leases + single-use markers; everything that must be atomic
//   A protected request makes exactly ONE call to the DO: consume the proof, then run the operation.
//
// Flow for any protected endpoint (lease/create, lease/renew, lease/check):
//   1. POST /challenge/get    { action, ...boundFields }  -> { challenge, seed, difficulty, expires_in }
//   2. Client finds a nonce:  SHA-256(seed .. ":" .. nonce) has >= `difficulty` leading zero BITS
//   3. POST /challenge/solve  { challenge, nonce }        -> { hmac, expires_in }
//   4. POST /lease/...        { ...normal body, hmac }
//
// Adding a new protected endpoint later:
//   - add an entry to ACTIONS (difficulty + which body fields get bound to the proof)
//   - add an operation with the same name to OPS (runs inside the DO, returns { status?, body })
//   - add a row to ROUTES: { action: "<that name>" }
//   The router verifies the proof at the edge, then the DO consumes it and runs your operation.
//   For an endpoint that needs no proof or no storage, add a ROUTES row with a plain `handler`.

import { DurableObject } from "cloudflare:workers";

/* ============================== config ============================== */

const LEASE_TTL_MS = 30 * 1000;
const CHALLENGE_TTL_MS = 60 * 1000; // time allowed to solve a challenge
const PROOF_TTL_MS = 60 * 1000; // time allowed to use the returned hmac
const USED_MARKER_TTL_MS = 120 * 1000; // must outlive CHALLENGE_TTL_MS / PROOF_TTL_MS
const SWEEP_INTERVAL_MS = 60 * 1000; // how often the DO deletes expired rows

const MAX_BODY_CHARS = 4096;
const MAX_FIELD_LEN = 512;
const LEASE_ID_RE = /^[A-Za-z0-9+/=_-]{1,256}$/;

// action -> difficulty (leading zero bits, ~2^N hashes on average) and the
// body fields that get cryptographically bound to the proof.
const ACTIONS = {
  "lease/create": { difficulty: 16, fields: ["user", "hwid", "place", "game"] },
  "lease/renew": { difficulty: 12, fields: ["PreviousLease", "NewLease"] },
  "lease/check": { difficulty: 12, fields: ["Lease"] },
};

/* ============================== helpers ============================== */

const enc = new TextEncoder();

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function b64Encode(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function b64urlEncode(bytes) {
  return b64Encode(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlDecode(str) {
  if (!/^[A-Za-z0-9_-]*$/.test(str)) return null;
  try {
    const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
}

async function sha256(str) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(str)));
}

function leadingZeroBits(bytes) {
  let n = 0;
  for (const b of bytes) {
    if (b === 0) {
      n += 8;
      continue;
    }
    n += Math.clz32(b) - 24;
    break;
  }
  return n;
}

/* ============================ HMAC tokens ============================ */
// token = "<payload>.<base64url(HMAC-SHA256(secret, domain + "|" + payload))>"
// `domain` ("challenge" / "proof") stops one kind of token being used as the other.

let cachedKey = null;
let cachedSecret = null;

async function getHmacKey(env) {
  if (cachedKey && cachedSecret === env.HMAC_SECRET) return cachedKey;
  cachedKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(env.HMAC_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
  cachedSecret = env.HMAC_SECRET;
  return cachedKey;
}

async function makeToken(env, domain, payload) {
  const key = await getHmacKey(env);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(`${domain}|${payload}`)));
  return `${payload}.${b64urlEncode(sig)}`;
}

// Returns the payload string if the signature is valid, otherwise null.
async function openToken(env, domain, token) {
  if (typeof token !== "string" || token.length === 0 || token.length > 1024) return null;
  const i = token.lastIndexOf(".");
  if (i < 1) return null;
  const payload = token.slice(0, i);
  const sig = b64urlDecode(token.slice(i + 1));
  if (!sig) return null;
  const key = await getHmacKey(env);
  // subtle.verify is constant-time
  const ok = await crypto.subtle.verify("HMAC", key, sig, enc.encode(`${domain}|${payload}`));
  return ok ? payload : null;
}

/* ===================== binding + proof verification ===================== */

// Hash of the action + the request fields it is tied to. Returns null if a field is missing/invalid.
async function bindingOf(action, body) {
  if (!Object.hasOwn(ACTIONS, action)) return null;
  const values = [];
  for (const field of ACTIONS[action].fields) {
    const v = body[field];
    if (typeof v === "number" && Number.isFinite(v)) values.push(String(v));
    else if (typeof v === "string" && v.length > 0 && v.length <= MAX_FIELD_LEN) values.push(v);
    else return null;
  }
  return b64urlEncode(await sha256(JSON.stringify([action, ...values])));
}

function getStore(env) {
  return env.LEASE_STORE.get(env.LEASE_STORE.idFromName("main"));
}

// Stateless proof checks (signature, action, expiry, binding). Single use is enforced
// later, inside the DO. Returns { response } on failure, { id } on success.
async function verifyProof(env, action, body) {
  const fail = (data, status) => ({ response: json(data, status) });

  if (typeof body.hmac !== "string" || !body.hmac) return fail({ error: "missing_hmac" }, 400);

  const payload = await openToken(env, "proof", body.hmac);
  if (payload === null) return fail({ error: "invalid_hmac" }, 401);

  const parts = payload.split(".");
  if (parts.length !== 4) return fail({ error: "invalid_hmac" }, 401);
  const [id, exp, act, bind] = parts;

  if (act !== action) return fail({ error: "invalid_hmac" }, 401);
  if (!/^\d+$/.test(exp) || Date.now() > Number(exp)) return fail({ error: "expired_hmac" }, 401);

  const expected = await bindingOf(action, body);
  if (expected === null) return fail({ error: "invalid_body" }, 400);
  if (bind !== expected) return fail({ error: "invalid_hmac" }, 401);

  return { id };
}

/* ======================= Durable Object: LeaseStore ======================= */
// One instance holds every lease and every single-use marker. All methods that
// read-then-write do so synchronously (no await in between), so they are atomic.

export class LeaseStore extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec("CREATE TABLE IF NOT EXISTS leases (id TEXT PRIMARY KEY, data TEXT NOT NULL, exp INTEGER NOT NULL)");
    this.sql.exec("CREATE TABLE IF NOT EXISTS used (k TEXT PRIMARY KEY, exp INTEGER NOT NULL)");
    this.alarmSet = false;
  }

  // ---- storage helpers (synchronous) ----

  // Returns the stored JSON string, or null if missing/expired.
  getLease(id) {
    const rows = this.sql.exec("SELECT data, exp FROM leases WHERE id = ?", id).toArray();
    if (rows.length === 0) return null;
    if (Date.now() > rows[0].exp) {
      this.sql.exec("DELETE FROM leases WHERE id = ?", id);
      return null;
    }
    return rows[0].data;
  }

  putLease(id, data) {
    this.sql.exec(
      "INSERT OR REPLACE INTO leases (id, data, exp) VALUES (?, ?, ?)",
      id,
      data,
      Date.now() + LEASE_TTL_MS
    );
    this.scheduleSweep();
  }

  deleteLease(id) {
    this.sql.exec("DELETE FROM leases WHERE id = ?", id);
  }

  // Marks (kind, id) as used. Returns false if it was already used. Atomic.
  consume(kind, id) {
    const key = `${kind}:${id}`;
    const rows = this.sql.exec("SELECT exp FROM used WHERE k = ?", key).toArray();
    if (rows.length > 0 && rows[0].exp > Date.now()) return false;
    this.sql.exec("INSERT OR REPLACE INTO used (k, exp) VALUES (?, ?)", key, Date.now() + USED_MARKER_TTL_MS);
    this.scheduleSweep();
    return true;
  }

  // ---- expired-row cleanup ----

  scheduleSweep() {
    if (this.alarmSet) return;
    this.alarmSet = true;
    Promise.resolve(this.ctx.storage.setAlarm(Date.now() + SWEEP_INTERVAL_MS)).catch(() => {
      this.alarmSet = false;
    });
  }

  async alarm() {
    const now = Date.now();
    this.sql.exec("DELETE FROM leases WHERE exp < ?", now);
    this.sql.exec("DELETE FROM used WHERE exp < ?", now);
    const left = this.sql
      .exec("SELECT (SELECT COUNT(*) FROM leases) + (SELECT COUNT(*) FROM used) AS n")
      .toArray()[0].n;
    if (left > 0) {
      this.alarmSet = true;
      await this.ctx.storage.setAlarm(Date.now() + SWEEP_INTERVAL_MS);
    } else {
      this.alarmSet = false;
    }
  }

  // ---- RPC entry points (called by the Worker) ----

  // Protected operation: consume the proof, then run OPS[op]. The consume happens
  // before any await, so a proof can never be used twice, even concurrently.
  async run(op, proofId, body) {
    if (!this.consume("p", proofId)) return { status: 401, body: { error: "hmac_used" } };
    const fn = Object.hasOwn(OPS, op) ? OPS[op] : null;
    if (!fn) return { status: 500, body: { error: "unknown_op" } };
    return await fn(this, body);
  }

  // Used by /challenge/solve. Returns true the first time, false afterwards.
  consumeChallenge(id) {
    return this.consume("c", id);
  }
}

/* ============================ operations (in the DO) ============================ */
// OPS[action](store, body) -> { status?: number, body: object }

const OPS = {
  "lease/create": (store, body) => {
    const { user, hwid, place, game, token } = body;
    if (typeof token !== "string" || token.length === 0 || token.length > MAX_FIELD_LEN) {
      return { status: 400, body: { error: "invalid_body" } };
    }
    // user/hwid/place/game were already validated by the proof binding check.
    const lease = b64Encode(crypto.getRandomValues(new Uint8Array(32)));
    store.putLease(lease, JSON.stringify({ user, hwid, place, game, token }));
    return { body: { generated: lease } };
  },

  "lease/renew": (store, body) => {
    const { PreviousLease, NewLease } = body;
    if (typeof PreviousLease !== "string" || typeof NewLease !== "string" ||
        !LEASE_ID_RE.test(PreviousLease) || !LEASE_ID_RE.test(NewLease)) {
      return { status: 400, body: { error: "invalid_body" } };
    }

    const data = store.getLease(PreviousLease);
    if (data === null) return { status: 404, body: { ok: false } };

    if (NewLease !== PreviousLease) store.deleteLease(PreviousLease);
    store.putLease(NewLease, data);
    return { body: { ok: true } };
  },

  "lease/check": async (store, body) => {
    const { Lease, Authentication } = body;
    if (typeof Lease !== "string" || !LEASE_ID_RE.test(Lease)) return { body: { doesnt_exist: true } };

    const raw = store.getLease(Lease);
    if (raw === null) return { body: { doesnt_exist: true } };

    let data;
    try {
      data = JSON.parse(raw);
    } catch {
      return { body: { doesnt_exist: true } };
    }

    // Compare SHA-256 digests of both values so the check doesn't leak length/timing.
    if (typeof Authentication !== "string") return { body: { auth_error: true } };
    const [a, b] = await Promise.all([sha256(Authentication), sha256(String(data.token))]);
    if (!crypto.subtle.timingSafeEqual(a, b)) return { body: { auth_error: true } };

    const { user, hwid, place, game } = data;
    return {
      body: {
        api_sucess: true, // spelling kept as requested
        linked_to: user,
        hwid,
        game,
        place,
      },
    };
  },
};

/* ============================ /challenge/* (edge) ============================ */

async function challengeGet(body, env) {
  const action = body.action;
  if (typeof action !== "string" || !Object.hasOwn(ACTIONS, action)) {
    return json({ error: "unknown_action" }, 400);
  }
  const bind = await bindingOf(action, body);
  if (bind === null) return json({ error: "invalid_body" }, 400);

  const id = b64urlEncode(crypto.getRandomValues(new Uint8Array(16)));
  const exp = Date.now() + CHALLENGE_TTL_MS;
  const difficulty = ACTIONS[action].difficulty;
  const challenge = await makeToken(env, "challenge", [id, exp, difficulty, action, bind].join("."));

  return json({ challenge, seed: id, difficulty, expires_in: CHALLENGE_TTL_MS / 1000 });
}

function normalizeNonce(n) {
  if (typeof n === "number") return Number.isSafeInteger(n) && n >= 0 ? String(n) : null;
  if (typeof n === "string" && /^\d{1,16}$/.test(n)) return n;
  return null;
}

async function challengeSolve(body, env) {
  const payload = await openToken(env, "challenge", body.challenge);
  if (payload === null) return json({ error: "invalid_challenge" }, 401);

  const parts = payload.split(".");
  if (parts.length !== 5) return json({ error: "invalid_challenge" }, 401);
  const [id, exp, diffStr, action, bind] = parts;

  if (!/^\d+$/.test(exp) || !/^\d+$/.test(diffStr) || !Object.hasOwn(ACTIONS, action)) {
    return json({ error: "invalid_challenge" }, 401);
  }
  if (Date.now() > Number(exp)) return json({ error: "expired_challenge" }, 401);

  const nonce = normalizeNonce(body.nonce);
  if (nonce === null) return json({ error: "invalid_nonce" }, 400);

  // Check the work at the edge first; wrong nonces never touch the DO.
  const digest = await sha256(`${id}:${nonce}`);
  if (leadingZeroBits(digest) < Number(diffStr)) return json({ error: "bad_solution" }, 400);

  // A correct solution can be redeemed once.
  if (!(await getStore(env).consumeChallenge(id))) return json({ error: "challenge_used" }, 401);

  const proofExp = Date.now() + PROOF_TTL_MS;
  const hmac = await makeToken(env, "proof", [id, proofExp, action, bind].join("."));
  return json({ hmac, expires_in: PROOF_TTL_MS / 1000 });
}

/* =============================== router =============================== */
// { handler(body, env) -> Response }                  runs at the edge, no proof
// { action }  -> proof verified at the edge, then OPS[action] runs in the DO

async function checkHealth(body, env) {
  return json({ok: true})
}

const ROUTES = {
  "/challenge/get": { handler: challengeGet },
  "/challenge/solve": { handler: challengeSolve },
  "/lease/create": { action: "lease/create" },
  "/lease/renew": { action: "lease/renew" },
  "/lease/check": { action: "lease/check" },
  "/health": { handler: checkHealth },
};

export default {
  async fetch(request, env) {
    try {
      if (request.method !== "POST") return json({ error: "method_not_allowed" }, 405);
      if (typeof env.HMAC_SECRET !== "string" || env.HMAC_SECRET.length < 16) {
        return json({ error: "server_misconfigured" }, 500);
      }

      const path = new URL(request.url).pathname.replace(/\/+$/, "");
      if (!Object.hasOwn(ROUTES, path)) return json({ error: "not_found" }, 404);
      const route = ROUTES[path];

      const text = await request.text();
      if (text.length > MAX_BODY_CHARS) return json({ error: "body_too_large" }, 413);

      let body;
      try {
        body = JSON.parse(text);
      } catch {
        return json({ error: "invalid_json" }, 400);
      }
      if (body === null || typeof body !== "object" || Array.isArray(body)) {
        return json({ error: "invalid_body" }, 400);
      }

      if (route.action) {
        const proof = await verifyProof(env, route.action, body);
        if (proof.response) return proof.response;
        const result = await getStore(env).run(route.action, proof.id, body);
        return json(result.body, result.status ?? 200);
      }
      return await route.handler(body, env);
    } catch (err) {
      console.error(err);
      return json({ error: "internal_error" }, 500);
    }
  },
};
