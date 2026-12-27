// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)
//
// The CONTROL tier: the full agent control plane, unlocked with an API key. One verb -
// CALL whisper.agents({op, args}) - POSTed to graph.whisper.online/api/query. The key
// is sent as X-API-Key and is NEVER logged or echoed. Pure fetch, zero dependencies.

import { buildAgentsQuery } from "./cypher.js";
import { decodeEnvelope } from "./envelope.js";
import { WhisperGraph } from "./graph.js";
import { check, noMoreThan, optionalAgent, plainArgs, refuse, requestOptionsOf, secondOf } from "./given.js";
import { NotFoundError, WhisperError, doFetch, isNotFound, parseJson, readCappedText } from "./http.js";
import { endpointsFor } from "./keyless.js";
import type { ControlResult, RequestOptions } from "./types.js";

const USER_AGENT = "whisper-edge/0.6";

/** Options for creating a control client. */
export interface ControlOptions extends RequestOptions {}

export interface RegisterArgs {
  /** The agent's human name (surfaced by list + RDAP). */
  name: string;
  /** Optional opt-in public contact email (surfaced in RDAP). */
  email?: string;
}

export interface IdentityArgs {
  name?: string;
  email?: string;
  /** Release (IRREVERSIBLE) the /128 at this address. */
  release?: boolean;
  address?: string;
}

export interface PolicyArgs {
  /** One agent, by id or /128. Leave `agent` and `address` out to mean your whole account. */
  agent?: string;
  /** The same by /128. Give one of the two, not both. */
  address?: string;
  /** Names to block: a list, or one name (default action stays as configured). An empty list counts as not given. */
  block?: string[] | string;
  /** Names to allow: a list, or one name. An empty list counts as not given. */
  allow?: string[] | string;
  /** Default action: "allow" | "deny". */
  default?: "allow" | "deny";
}

export interface LogsArgs {
  /** Narrow to one agent (id or /128 address). */
  agent?: string;
  /** "dns" | "conn" | "alloc" | "all" (omit for all). */
  kind?: string;
  /** Window start (epoch-ms, RFC-3339, or relative like "-1h"). */
  from?: string;
  /** Window end. */
  to?: string;
  /** Max rows (default 1000, cap 10k). */
  limit?: number;
}

/**
 * Which policy a call means: one agent's, or the account's when no agent is named. A selector has to
 * hold a name; leave it out to mean the account.
 */
function policySelector(args: PolicyArgs): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const k of ["agent", "address"] as const) {
    if (!(k in args)) continue;
    const v: unknown = args[k];
    if (typeof v !== "string" || v.trim() === "") {
      throw refuse(`policy was given an empty "${k}", so nothing was sent. Name the agent, or leave "${k}" out to mean the whole account.`);
    }
    out[k] = v.trim();
  }
  if (Object.keys(out).length > 1) throw refuse('policy takes "agent" or "address", not both, so nothing was sent.');
  return out;
}

/** A list of names for the policy: an array, or one name. An empty list counts as not given. */
function policyNames(args: PolicyArgs, field: "allow" | "block"): Record<string, unknown> {
  const v: unknown = args[field];
  if (v === undefined || v === null) return {};
  if (!Array.isArray(v) && typeof v !== "string") throw refuse(`policy takes a list of names as "${field}", so nothing was sent.`);
  return v.length > 0 ? { [field]: v } : {};
}

/** The ops that only read: {@link WhisperControl.agents} sends them as they are given. */
const READS = ["list", "logs", "agent", "history"];

/**
 * The Whisper control plane, authenticated with an owner API key. Every method runs one
 * `whisper.agents` op and returns the normalised {@link ControlResult}. Confined to YOUR
 * tenant by the key. Runs in any fetch runtime - no CLI, no Node built-ins.
 */
export class WhisperControl {
  private readonly key: string;
  private readonly opts: ControlOptions;
  private graphClient?: WhisperGraph;

  constructor(apiKey: string, opts: ControlOptions = {}) {
    const k = (apiKey ?? "").trim();
    if (k === "") {
      throw new WhisperError("no API key - pass your whisper_live_ key (never hard-code it; read it from the environment)", { status: 401 });
    }
    this.key = k;
    this.opts = opts;
  }

  /**
   * The graph namespace, bound to this SAME key + options (control(key).graph.identify(...)).
   * With the key bound every verb runs unlimited: the direct reads, raw query() Cypher, the
   * multi-step flows, and submit. It rides the one control auth path (no second auth
   * mechanism); the keyless taste needs no control client at all (just graph()). Built
   * lazily on first read. See {@link WhisperGraph}.
   */
  get graph(): WhisperGraph {
    return (this.graphClient ??= new WhisperGraph(this.key, this.opts));
  }

  private merge(extra?: RequestOptions): RequestOptions {
    const mine = requestOptionsOf(this.opts);
    const own = requestOptionsOf(extra);
    return { ...mine, ...own, endpoints: { ...plainArgs("endpoints", mine.endpoints, false), ...plainArgs("endpoints", own.endpoints, false) } };
  }

  /** Run an arbitrary control-plane Cypher query and return the normalised result. */
  async query(cypher: string, reqOpts?: RequestOptions): Promise<ControlResult> {
    const o = this.merge(reqOpts);
    const url = endpointsFor(o).control;
    const resp = await doFetch(
      url,
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json",
          "user-agent": USER_AGENT,
          "x-api-key": this.key,
        },
        body: JSON.stringify({ query: cypher }),
      },
      o,
      "control plane",
    );
    const text = await readCappedText(resp);
    const body = parseJson(text, "control plane", resp.status);
    const env = decodeEnvelope(body, resp.status);
    if (!env.ok || env.problem) {
      const p = env.problem ?? { status: env.status };
      const message = p.detail ?? p.title ?? `control plane returned status ${p.status ?? env.status}`;
      if (isNotFound(p)) throw new NotFoundError(message, p);
      throw new WhisperError(message, p);
    }
    return env.result ?? { columns: [], rows: [], records: [], raw: body, status: env.status };
  }

  /**
   * Run `CALL whisper.agents({op, args})` and return the normalised result. The arguments go out as
   * they are given. For an op that changes something, `agent` and `address` have to hold a value when
   * they are there, and a request option it does not know rejects: nothing is sent.
   */
  async agents(op: string, args?: Record<string, unknown>, reqOpts?: RequestOptions): Promise<ControlResult> {
    const writes = !READS.includes(op);
    if (writes) {
      noMoreThan(op, arguments, 3);
      check(op, undefined, [], reqOpts, this.opts);
    }
    return this.query(buildAgentsQuery(op, plainArgs(op, args, writes)), reqOpts);
  }

  /**
   * Mint a BRAND-NEW agent with its own routable /128 AND its own API key (op:register).
   * The new key appears in the returned record as `api_key` and is shown ONCE - capture it.
   */
  register(args: RegisterArgs, reqOpts?: RequestOptions): Promise<ControlResult> {
    const o = secondOf("register", reqOpts, arguments);
    check("register", args, ["name", "email"], o, this.opts);
    const name = (args.name ?? "").trim();
    if (name === "") throw new WhisperError("register needs a name", { status: 400 });
    const a: Record<string, unknown> = { label: name };
    if (args.email?.trim()) a.contact_email = args.email.trim();
    return this.agents("register", a, o);
  }

  /** Create (or, with `release`, tear down) the caller's own /128 identity (op:identity). */
  async identity(args: IdentityArgs = {}, reqOpts?: RequestOptions): Promise<ControlResult> {
    const o = secondOf("identity", reqOpts, arguments);
    check("identity", args, ["name", "email", "release", "address"], o, this.opts);
    const release: unknown = args.release;
    if (release !== undefined && release !== null && typeof release !== "boolean") {
      throw refuse('identity takes true or false as "release", so nothing was sent.');
    }
    for (const k of ["name", "address"] as const) {
      if (args[k] !== undefined && args[k] !== null && !args[k]?.trim()) throw refuse(`identity was given an empty "${k}", so nothing was sent.`);
    }
    if (args.release && !args.address) throw refuse("identity needs the address to release, so nothing was sent.");
    const a: Record<string, unknown> = {};
    if (args.name?.trim()) a.label = args.name.trim();
    if (args.email?.trim()) a.contact_email = args.email.trim();
    if (args.release) a.release = true;
    if (args.address?.trim()) a.address = args.address.trim();
    return this.agents("identity", a, o);
  }

  /** List your agents (kind: "agents" | "records" | "identities"; default "agents"). */
  list(kind = "agents", reqOpts?: RequestOptions): Promise<ControlResult> {
    return this.agents("list", { kind }, reqOpts);
  }

  /** Per-agent detail + live counters. `selector` is an agent id or a /128 address. */
  agent(selector: string, reqOpts?: RequestOptions): Promise<ControlResult> {
    const s = (selector ?? "").trim();
    if (s === "") throw new WhisperError("agent needs an <agent|address>", { status: 400 });
    const a: Record<string, unknown> = s.includes(":") ? { address: s } : { agent: s };
    return this.agents("agent", a, reqOpts);
  }

  /**
   * Read (no policy fields) or set a DNS resolver policy (op:policy): one agent's with `agent` (an id
   * or a /128) or `address`, your whole account's without them.
   *
   * An agent's own policy takes the place of the account's for that agent. It starts empty: name in it
   * all that shall hold there.
   *
   * Like every call here that writes, it rejects with a {@link WhisperError} on a field it does not
   * know, and nothing is sent.
   */
  async policy(args: PolicyArgs = {}, reqOpts?: RequestOptions): Promise<ControlResult> {
    const o = secondOf("policy", reqOpts, arguments);
    check("policy", args, ["agent", "address", "block", "allow", "default"], o, this.opts);
    const a: Record<string, unknown> = { ...policySelector(args), ...policyNames(args, "block"), ...policyNames(args, "allow") };
    const action: unknown = args.default;
    if (action !== undefined && action !== null && typeof action !== "string") {
      throw refuse('policy takes "allow" or "deny" as "default", so nothing was sent.');
    }
    if (action) a.default = action;
    return this.agents("policy", a, o);
  }

  /** Query recent DNS / connection / allocation activity from warm storage (op:logs). */
  logs(args: LogsArgs = {}, reqOpts?: RequestOptions): Promise<ControlResult> {
    const a: Record<string, unknown> = {};
    if (args.agent?.trim()) a.agent = args.agent.trim();
    if (args.kind?.trim()) a.kind = args.kind.trim();
    if (args.from?.trim()) a.from = args.from.trim();
    if (args.to?.trim()) a.to = args.to.trim();
    if (typeof args.limit === "number" && args.limit > 0) a.limit = args.limit;
    return this.agents("logs", a, reqOpts);
  }

  /** Fetch egress-connection info for an agent (op:connect). `selector` is optional. */
  async connect(selector?: string, reqOpts?: RequestOptions): Promise<ControlResult> {
    const o = secondOf("connect", reqOpts, arguments);
    check("connect", undefined, [], o, this.opts);
    const agent = optionalAgent("connect", selector);
    const a: Record<string, unknown> = agent === undefined ? {} : { agent };
    return this.agents("connect", a, o);
  }

  /**
   * FULLY revoke an agent - withdraw its /128, PTR, tokens, and API key (op:revoke).
   * `agent` is its id, its /128 address, or its label.
   *
   * Rejects with {@link NotFoundError} when nothing was revoked: no agent of yours matches,
   * because it was revoked already or is not in your account. Do not retry that; `list()`
   * shows what is left. Both ways the plane says it reject: the NOT_FOUND error of current
   * servers, and the `status: not_found` row older ones answered with ok:true.
   */
  async revoke(agent: string, reqOpts?: RequestOptions): Promise<ControlResult> {
    const s = (agent ?? "").trim();
    if (s === "") throw new WhisperError("revoke needs an <agent>", { status: 400 });
    const o = secondOf("revoke", reqOpts, arguments);
    check("revoke", undefined, [], o, this.opts);
    const res = await this.agents("revoke", { agent: s }, o);
    const rec = res.records[0];
    const row = rec && typeof rec.item === "object" && rec.item !== null ? (rec.item as Record<string, unknown>) : rec;
    if (row && revokeRowNotFound(row)) {
      const said = [row.message, row.detail].find((v): v is string => typeof v === "string" && v.trim() !== "");
      throw new NotFoundError(
        said ?? `nothing was revoked: no agent of yours matches ${JSON.stringify(s)}. ` +
          "If you revoked it before, there is nothing left to revoke; list() shows what is left",
      );
    }
    return res;
  }
}

/** An older plane's revoke row says not_found (only the first of status/state present is read). */
function revokeRowNotFound(row: Record<string, unknown>): boolean {
  for (const k of ["status", "state"]) {
    const v = row[k];
    if (typeof v === "string") return v.trim().toLowerCase() === "not_found";
  }
  return false;
}

/** Create a control client bound to `apiKey`. Sugar for `new WhisperControl(apiKey, opts)`. */
export function control(apiKey: string, opts?: ControlOptions): WhisperControl {
  return new WhisperControl(apiKey, opts);
}
