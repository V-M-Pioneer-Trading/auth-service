/**
 * meta#199: a visitor can look, never touch. Every mutating operation of the committed openapi.json, called with no
 * credential (empty body, then a malformed JSON body) and with a bad credential, answers 401 and changes nothing: the
 * credential row is as it was, st-gateway is never called, and no token is minted. The routes are read from the spec,
 * never listed by hand. Real app, real verifier, real SQLite store and poller; st-gateway and the minter are counting fakes.
 */
import { createPublicKey, generateKeyPairSync, sign } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import request from "supertest";

import { getCredential, sqliteVaultStore } from "../db/credential";
import { openInMemory } from "../db/database";
import { createVerifier } from "../jwt/verify";
import { createM2MService } from "../m2m/service";
import { Poller } from "../poller";
import { createApp } from "../server";
import { credential, NOW, TEST_ORIGIN, time } from "../testSupport/createTestApp";
import { FakeUpstream } from "../testSupport/fakeUpstream";

jest.setTimeout(30000);

const SHARED = "vault-shared-secret-for-tests";
const INTROSPECTION = "introspection-secret-for-tests";
const CALLER = "automation-caller-secret-for-tests";
const key = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
const foreign = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
const b64u = (b: Buffer | string): string => Buffer.from(b).toString("base64url");
// A token signed by a key this service does not trust.
const forgedJwt = (): string => {
  const input = `${b64u(JSON.stringify({ alg: "RS256", typ: "JWT" }))}.${b64u(JSON.stringify({ sub: "user_test", scope: "agent:reset", exp: Math.floor(NOW / 1000) + 3600 }))}`;
  return `${input}.${b64u(sign("sha256", Buffer.from(input), foreign))}`;
};

interface Spec {
  paths: Record<string, Record<string, unknown>>;
}
const spec = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "..", "openapi.json"), "utf8")) as Spec;
const writes = Object.entries(spec.paths).flatMap(([p, methods]) =>
  (["post", "put", "patch", "delete"] as const).filter((m) => m in methods).map((method) => ({ method, url: p.replace(/\{\w+\}/g, "x") })),
);

function world() {
  const db = openInMemory();
  const store = sqliteVaultStore(db);
  const row = credential({ email: "pilot@example.com", resetDate: time("2026-09-01T00:00:00Z"), nextPredictedReset: time("2099-01-01T00:00:00Z") });
  store.upsert(row, NOW);
  const upstream = new FakeUpstream();
  const log = (): void => undefined;
  const poller = new Poller({ store, upstream, log, now: () => NOW, monotonic: () => 0 });
  const mints: string[] = [];
  const m2m = createM2MService(
    { callers: [{ name: "automation-service", secret: CALLER, machineKey: "sk_machine_sentinel" }], devSigningKey: undefined, issuer: "", clerkTokensUrl: "" },
    SHARED,
    INTROSPECTION,
    { log, env: {}, mintFor: (caller) => () => { mints.push(caller); return Promise.reject(new Error("a mint was asked for")); } },
  );
  const app = createApp({
    corsAllowedOrigin: TEST_ORIGIN,
    credentials: store,
    now: () => NOW,
    log,
    m2m,
    vault: { sharedSecret: SHARED, store, poller, log },
    introspection: { secret: INTROSPECTION, verifier: createVerifier({ key: createPublicKey(key), issuer: "" }) },
  });
  return { app, db, upstream, mints, poller, before: getCredential(db) };
}

describe("write refusal for a caller with no valid credential", () => {
  it("the spec yields mutating routes", () => {
    expect(writes.length).toBeGreaterThan(0);
  });

  it("every one answers 401 to no credential (empty or malformed body) and to a bad one, and changes nothing", async () => {
    const w = world();
    try {
      const bad = { Authorization: `Bearer ${forgedJwt()}`, "X-Auth-Service-Secret": "wrong", "X-Introspection-Secret": "wrong", "X-M2M-Caller-Secret": "wrong" };
      for (const { method, url } of writes) {
        const label = `${method.toUpperCase()} ${url}`;
        const empty = await request(w.app)[method](url);
        const malformed = await request(w.app)[method](url).set("Content-Type", "application/json").send("{not json");
        const wrong = await request(w.app)[method](url).set(bad).set("Content-Type", "application/json").send("{not json");
        expect([label, empty.status, malformed.status, wrong.status]).toEqual([label, 401, 401, 401]);
      }
      expect(w.upstream.rootCalls).toEqual([]);
      expect(w.upstream.registerCalls).toEqual([]);
      expect(w.mints).toEqual([]);
      expect(getCredential(w.db)).toEqual(w.before);
    } finally {
      await w.poller.stop();
    }
  });
});
