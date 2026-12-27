// SPDX-License-Identifier: MIT
//
// The fields of the calls that change something: which of them go out, and which are refused.
import { test } from "node:test";
import assert from "node:assert/strict";
import { agentEgress, control, WhisperControl, WhisperError } from "../dist/index.js";

/** A client whose every request lands in `sent`. */
function client(opts = {}) {
  const sent = [];
  const fetch = async (url, init) => {
    sent.push(JSON.parse(init.body).query);
    return new Response(JSON.stringify({ ok: true, result: { columns: ["key", "value"], rows: [["default", "deny"]] } }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  };
  return { c: control("whisper_live_EXAMPLE", { fetch, ...opts }), sent };
}

const GOES_OUT = [
  [{ agent: "scout", block: ["x.com"] }, "agent:'scout',block:['x.com']"],
  [{ agent: " 2a04:2a01:1::9 ", default: "deny" }, "agent:'2a04:2a01:1::9',default:'deny'"],
  [{ address: "2a04:2a01:1::9", allow: ["z.com"] }, "address:'2a04:2a01:1::9',allow:['z.com']"],
  [{ agent: "scout" }, "agent:'scout'"], // reads that agent's policy
  [{ block: "x.com", default: "allow" }, "block:'x.com',default:'allow'"],
  [{ block: [], allow: ["z.com"] }, "allow:['z.com']"],
  [{ default: undefined, allow: null, block: undefined }, ""],
];
for (const [given, args] of GOES_OUT) {
  test(`policy sends {${args}}`, async () => {
    const { c, sent } = client();
    await c.policy(given);
    assert.deepEqual(sent, [`CALL whisper.agents({op:'policy', args:{${args}}})`]);
  });
}

const refusal = (named) => (e) =>
  e instanceof WhisperError && e.status === 400 && e.message.includes(`"${named}"`) && e.message.includes("nothing was sent");

const REFUSED = [
  ["agent", { agent: undefined }],
  ["agent", { agent: null }],
  ["agent", { agent: "" }],
  ["agent", { agent: "  " }],
  ["agent", { agent: 7 }],
  ["agent", { agent: ["scout"] }],
  ["address", { address: "" }],
  ["address", { agent: "scout", address: "2a04:2a01:1::9" }],
  ["agnet", { agnet: "scout" }],
  ["id", { id: "scout" }],
  ["timeoutMs", { timeoutMs: 5000 }], // a request option: it goes into the second argument
  ["bundles", { bundles: ["ads"] }],
  ["block", { block: { 0: "x.com" } }],
  ["allow", { allow: 7 }],
  ["block", { block: () => 1 }],
  ["block", { block: { length: 0, 0: "x.com" } }],
  ["default", { default: false }],
];
for (const [named, extra] of REFUSED) {
  test(`policy refuses ${JSON.stringify(extra, (_, v) => (v === undefined ? "undefined" : v))}`, async () => {
    const { c, sent } = client();
    await assert.rejects(c.policy({ block: ["x.com"], ...extra }), refusal(named));
    assert.deepEqual(sent, []);
  });
}

test("policy refuses an unknown field that is inherited, hidden, a getter or a symbol", async () => {
  const { c, sent } = client();
  const given = { block: ["x.com"] };
  class Getter { get agnet() { return "scout"; } }
  await assert.rejects(c.policy(Object.assign(new Getter(), given)), refusal("agnet"));
  await assert.rejects(c.policy(Object.assign(Object.create({ agnet: "scout" }), given)), refusal("agnet"));
  await assert.rejects(c.policy(Object.defineProperty({ ...given }, "agnet", { value: "scout", enumerable: false })), refusal("agnet"));
  await assert.rejects(c.policy({ ...given, [Symbol("agent")]: "scout" }), refusal("Symbol(agent)"));
  await assert.rejects(c.policy(Object.assign(Object.create({ [Symbol("agent")]: "scout" }), given)), refusal("Symbol(agent)"));
  const bare = Object.assign(Object.create(null), { agnet: "scout" });
  await assert.rejects(c.policy(Object.assign(Object.create(bare), given)), refusal("agnet"));
  assert.deepEqual(sent, []);
});

test("policy reads a field that is inherited or a getter", async () => {
  const { c, sent } = client();
  class Getter { get agent() { return "scout"; } }
  await c.policy(Object.assign(new Getter(), { block: ["x.com"] }));
  await c.policy(Object.assign(Object.create({ agent: "scout" }), { block: ["x.com"] }));
  assert.deepEqual(sent, Array(2).fill("CALL whisper.agents({op:'policy', args:{agent:'scout',block:['x.com']}})"));
});

const nothingSent = (e) => e instanceof WhisperError && e.status === 400 && e.message.includes("nothing was sent");
const REFUSED_CALLS = {
  "policy with a third argument": (c) => c.policy({ block: ["x.com"] }, {}, { agent: "scout" }),
  "policy with a name in place of its fields": (c) => c.policy("scout"),
  "identity with a third argument": (c) => c.identity({ name: "scout" }, {}, { address: "2a04:2a01:1::9" }),
  "register with a third argument": async (c) => c.register({ name: "scout" }, {}, { email: "ops@acme.co" }),
  "revoke with a third argument": (c) => c.revoke("scout", {}, { agent: "other" }),
  "connect with a third argument": (c) => c.connect("scout", {}, { agent: "other" }),
  "connect with an empty agent": (c) => c.connect(""),
  "connect with a blank agent": (c) => c.connect("  "),
  "identity, release as a text": (c) => c.identity({ release: "false", address: "2a04:2a01:1::9" }),
  "identity, release without an address": (c) => c.identity({ release: true }),
  "identity, release of an empty address": (c) => c.identity({ release: true, address: " " }),
  "identity with an empty name": (c) => c.identity({ name: "" }),
  "agents, policy with an agent that is not set": (c) => c.agents("policy", { agent: undefined, block: ["x.com"] }),
  "agents, connect with an empty agent": (c) => c.agents("connect", { agent: "" }),
  "agents, connect with an agent that is null": (c) => c.agents("connect", { agent: null }),
  "agents, policy with an of_agent that is not set": (c) => c.agents("policy", { of_agent: undefined, block: ["x.com"] }),
  "policy, a blank endpoint": (c) => c.policy({ block: ["x.com"] }, { endpoints: { control: " " } }),
  "policy, a number and then an agent": (c) => c.policy({ block: ["x.com"] }, 0, { agent: "scout" }),
  "policy, a number and then a list": (c) => c.policy({ block: ["x.com"] }, 0, ["scout"]),
  "agents, policy with an address that is not set": (c) => c.agents("policy", { address: undefined, block: ["x.com"] }),
  "agents, policy with an agent beside the arguments": (c) => c.agents("policy", { block: ["x.com"] }, { agent: "scout" }),
  "agents, policy with a fourth argument": (c) => c.agents("policy", { block: ["x.com"] }, {}, { agent: "scout" }),
  "agents, a field that is a symbol": (c) => c.agents("policy", { block: ["x.com"], [Symbol("agent")]: "scout" }),
  "policy, an endpoint it does not know": (c) => c.policy({ block: ["x.com"] }, { endpoints: { contrl: "http://127.0.0.1:9/q" } }),
  "policy, an endpoint that is not set": (c) => c.policy({ block: ["x.com"] }, { endpoints: { control: undefined } }),
  "agents, an endpoint it does not know": (c) => c.agents("policy", { block: ["x.com"] }, { endpoints: { contrl: "http://127.0.0.1:9/q" } }),
};
for (const [what, call] of Object.entries(REFUSED_CALLS)) {
  test(`refused: ${what}`, async () => {
    const { c, sent } = client();
    await assert.rejects(call(c), nothingSent);
    assert.deepEqual(sent, []);
  });
}

test("an endpoint of the client that is not known is refused", async () => {
  const { c, sent } = client({ endpoints: { contrl: "http://127.0.0.1:9/q" } });
  await assert.rejects(c.policy({ block: ["x.com"] }), nothingSent);
  assert.deepEqual(sent, []);
});

test("agents sends a field that is inherited or a getter, and a read as before", async () => {
  const { c, sent } = client();
  class Getter { get agent() { return "scout"; } }
  await c.agents("policy", Object.assign(new Getter(), { block: ["x.com"] }));
  await c.agents("policy", Object.assign(Object.create({ agent: "scout" }), { block: ["x.com"] }));
  await c.agents("policy", Object.assign(Object.create(Object.assign(Object.create(null), { agent: "scout" })), { block: ["x.com"] }));
  await c.agents("register", { label: "scout", contact_email: undefined });
  await c.agents("logs", { agent: undefined, kind: "dns" });
  assert.deepEqual(sent, [
    ...Array(3).fill("CALL whisper.agents({op:'policy', args:{agent:'scout',block:['x.com']}})"),
    "CALL whisper.agents({op:'register', args:{label:'scout'}})",
    "CALL whisper.agents({op:'logs', args:{kind:'dns'}})",
  ]);
});

test("request options that are inherited count, and one that is not set leaves the client's", async () => {
  const mine = client();
  const other = client();
  const to = [];
  const fetch = async (url, init) => { to.push(url); other.sent.push(JSON.parse(init.body).query); return new Response('{"ok":true,"result":{"columns":[],"rows":[]}}', { status: 200 }); };
  await mine.c.policy({ block: ["x.com"] }, Object.create({ fetch, endpoints: { control: "http://127.0.0.1:9/q" } }));
  assert.deepEqual(to, ["http://127.0.0.1:9/q"]);
  assert.equal(other.sent.length, 1);
  assert.equal(mine.sent.length, 0);
  await mine.c.policy({ block: ["x.com"] }, { fetch: undefined, timeoutMs: undefined });
  assert.equal(mine.sent.length, 1);
});

test("the calls can be handed to whatever maps a list", async () => {
  const { c, sent } = client();
  await Promise.all(["scout", "other"].map(c.revoke, c));
  await Promise.all([{ agent: "scout" }, { agent: "other" }].map(c.policy, c));
  await Promise.all(Array.from(["scout", "other"], c.connect, c)); // hands over the value and the index
  const all = [];
  new Set(["scout", "other"]).forEach((...given) => all.push(c.revoke(...given)));
  await Promise.all(all);
  assert.equal(sent.length, 8);
});

test("the calls go through agents(), so a client of one's own can hold them", async () => {
  const seen = [];
  class Mine extends WhisperControl {
    async agents(op) { seen.push(op); throw new Error("held"); }
  }
  const c = new Mine("whisper_live_EXAMPLE", { fetch: () => { throw new Error("not to be reached"); } });
  await assert.rejects(c.policy({ block: ["x.com"] }), /held/);
  await assert.rejects(c.revoke("scout"), /held/);
  await assert.rejects(c.register({ name: "scout" }), /held/);
  await assert.rejects(c.identity({ name: "scout" }), /held/);
  await assert.rejects(c.connect(), /held/);
  assert.deepEqual(seen, ["policy", "revoke", "register", "identity", "connect"]);
});

test("agentEgress refuses an option it does not know and an empty agent, and takes its own", async () => {
  const sent = [];
  const fetch = async (url, init) => { sent.push(JSON.parse(init.body).query); return new Response('{"ok":true,"result":{"columns":[],"rows":[]}}', { status: 200 }); };
  await assert.rejects(agentEgress("whisper_live_EXAMPLE", undefined, { fetch, agent: "scout" }), refusal("agent"));
  await assert.rejects(agentEgress("whisper_live_EXAMPLE", " ", { fetch }), nothingSent);
  assert.deepEqual(sent, []);
  const own = { fetch, tier: "anyip", transport: "forward", forwardUrl: "http://127.0.0.1:9", retries: 0, retryDelayMs: 1, timeoutMs: 5000 };
  await assert.rejects(agentEgress("whisper_live_EXAMPLE", "scout", own), /did not return an HTTP-CONNECT proxy/); // the answer above names none
  await assert.rejects(agentEgress("whisper_live_EXAMPLE", undefined, { fetch }), /did not return an HTTP-CONNECT proxy/);
  assert.deepEqual(sent, [
    "CALL whisper.agents({op:'connect', args:{agent:'scout',tier:'anyip'}})",
    "CALL whisper.agents({op:'connect', args:{tier:'socks5'}})",
  ]);
});

const CALLS = {
  agents: (c, reqOpts) => c.agents("policy", { block: ["x.com"] }, reqOpts),
  policy: (c, reqOpts) => c.policy({ block: ["x.com"] }, reqOpts),
  identity: (c, reqOpts) => c.identity({ name: "scout" }, reqOpts),
  register: async (c, reqOpts) => c.register({ name: "scout" }, reqOpts),
  connect: (c, reqOpts) => c.connect(undefined, reqOpts),
  revoke: (c, reqOpts) => c.revoke("scout", reqOpts),
};
for (const [name, call] of Object.entries(CALLS)) {
  test(`${name} refuses a field it does not know beside the request options`, async () => {
    const { c, sent } = client();
    await assert.rejects(call(c, { agent: "other" }), refusal("agent"));
    assert.deepEqual(sent, []);
  });
  test(`${name} refuses one among the options of the client`, async () => {
    const { c, sent } = client({ agent: "other" });
    await assert.rejects(call(c), refusal("agent"));
    assert.deepEqual(sent, []);
  });
  test(`${name} takes every request option there is`, async () => {
    const { c, sent } = client({ endpoints: {} });
    const { signal } = new AbortController();
    await call(c, { timeoutMs: 5000, signal, endpoints: {}, onFlowEvent() {} });
    assert.equal(sent.length, 1);
  });
}

test("identity and register refuse a field they do not know", async () => {
  const { c, sent } = client();
  await assert.rejects(c.identity({ label: "scout" }), refusal("label"));
  await assert.rejects(async () => c.register({ name: "scout", label: "scout" }), refusal("label"));
  assert.deepEqual(sent, []);
});

test("every field the calls do know still passes", async () => {
  const { c, sent } = client();
  await c.policy({ default: "deny", allow: ["z.com"], block: ["x.com"] });
  await c.register({ name: "scout", email: "ops@acme.co" });
  await c.identity({ name: "scout", email: "ops@acme.co" });
  await c.identity({ release: true, address: "2a04:2a01:1::9" });
  assert.equal(sent.length, 4);
});
