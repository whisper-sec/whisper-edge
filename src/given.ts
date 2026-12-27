// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)
//
// What a caller handed to a call that changes something. All of it is either used or refused, and
// a refusal comes before anything is sent.

import { WhisperError } from "./http.js";
import type { Endpoints, RequestOptions } from "./types.js";

/** The {@link RequestOptions} there are. As a record, so that a new one does not compile until it is named here. */
export const REQUEST_OPTIONS = Object.keys({
  timeoutMs: 0, signal: 0, fetch: 0, endpoints: 0, onFlowEvent: 0,
} satisfies Record<keyof RequestOptions, 0>) as (keyof RequestOptions)[];

const ENDPOINTS = Object.keys({ control: 0, rdap: 0, verify: 0, flowRun: 0 } satisfies Record<keyof Endpoints, 0>);

/** The refusal of a call. */
export function refuse(message: string): WhisperError {
  return new WhisperError(message, { status: 400 });
}

/** The names in an object: its own, those it inherits, getters and symbols too. */
export function namesIn(o: object): PropertyKey[] {
  const names = new Set<PropertyKey>(Reflect.ownKeys(o));
  for (let up = Object.getPrototypeOf(o); up && !Object.hasOwn(up, "hasOwnProperty"); up = Object.getPrototypeOf(up)) {
    for (const name of Reflect.ownKeys(up)) {
      const d = Object.getOwnPropertyDescriptor(up, name);
      if (d && (d.enumerable || d.get)) names.add(name);
    }
  }
  return [...names];
}

/** Refuses a field that the call does not know, and anything that is no object of fields. */
export function onlyKnown(call: string, given: unknown, known: readonly string[]): void {
  if (given === undefined) return;
  if (given === null || (typeof given !== "object" && typeof given !== "function")) {
    throw refuse(`${call} takes its fields as an object, so nothing was sent.`);
  }
  for (const name of namesIn(given)) {
    if (typeof name !== "string" || !known.includes(name)) {
      throw refuse(`${call} does not know the field "${String(name)}", so nothing was sent. It takes: ${known.join(", ")}.`);
    }
  }
}

/** The same for request options, of a call or of a client, down to the names of the endpoints. */
export function onlyRequestOptions(call: string, given: RequestOptions | null | undefined, more: readonly string[] = []): void {
  if (given === null || given === undefined) return;
  onlyKnown(call, given, [...REQUEST_OPTIONS, ...more]);
  const ends = given.endpoints;
  if (ends === undefined || ends === null) return;
  onlyKnown(`${call}, in its endpoints,`, ends, ENDPOINTS);
  if ("control" in ends && (typeof ends.control !== "string" || ends.control.trim() === "")) {
    throw refuse(`${call} was given an empty endpoint "control", so nothing was sent. Give its address, or leave it out.`);
  }
}

/** Refuses an argument past those that the call takes. */
export function noMoreThan(call: string, given: IArguments, takes: number): void {
  if (Array.from(given).slice(takes).some((v) => v !== undefined)) {
    throw refuse(`${call} takes no more than ${takes} arguments, so nothing was sent.`);
  }
}

/**
 * The request options of a call that takes them second. An argument past them is refused. What a mapper
 * adds by itself, as in `names.map(c.revoke, c)`, is nobody's option and is left out.
 */
export function secondOf(call: string, options: RequestOptions | undefined, given: IArguments): RequestOptions | undefined {
  const [first, second, all] = Array.from(given) as unknown[];
  const mapped = typeof second === "number" ? all === undefined || (Array.isArray(all) && all[second] === first) : all instanceof Set && second === first;
  if (mapped && given.length <= 3) return undefined;
  noMoreThan(call, given, 2);
  return options;
}

/** What a call that changes something is given: its own fields, and the request options of the call and of its client. */
export function check(call: string, args: unknown, known: readonly string[], ...options: (RequestOptions | null | undefined)[]): void {
  onlyKnown(call, args, known);
  for (const o of options) onlyRequestOptions(call, o);
}

/** The name of an agent that may be left out, but not be empty. */
export function optionalAgent(call: string, selector: unknown): string | undefined {
  if (selector === undefined || selector === null) return undefined;
  if (typeof selector !== "string" || selector.trim() === "") {
    throw refuse(`${call} was given an empty agent, so nothing was sent. Name the agent, or leave it out.`);
  }
  return selector.trim();
}

/** The request options in `given` that are set, and no other field of it. */
export function requestOptionsOf(given: RequestOptions | null | undefined): RequestOptions {
  const out: Record<string, unknown> = {};
  if (given) for (const k of REQUEST_OPTIONS) if (given[k] !== undefined) out[k] = given[k];
  return out as RequestOptions;
}

const SELECTORS = ["agent", "address", "of_agent"];

/** The arguments of an op as one plain map. Refuses one it cannot send, and a selector that holds nothing. */
export function plainArgs(op: string, given: object | null | undefined, writes: boolean): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (given === undefined || given === null) return out;
  if (typeof given !== "object" || Array.isArray(given)) throw refuse(`${op} takes its arguments as an object, so nothing was sent.`);
  for (const name of namesIn(given)) {
    if (typeof name !== "string") throw refuse(`${op} cannot send the field "${String(name)}", so nothing was sent.`);
    const v = (given as Record<string, unknown>)[name];
    if (writes && SELECTORS.includes(name) && (v === undefined || v === null || (typeof v === "string" && v.trim() === ""))) {
      throw refuse(`${op} was given an empty "${name}", so nothing was sent. Name the agent, or leave "${name}" out.`);
    }
    out[name] = v;
  }
  return out;
}
