#!/usr/bin/env node
/**
 * bxh-msf: ask the person's own Metasploit something, through the runner.
 *
 * This program holds no Metasploit token and never talks to Metasploit. It posts the request
 * to the runner, which decides what may go on: reading Metasploit's catalogue always, and a
 * module's check or a module run only in a run the person started in owned-target mode, aimed
 * by the runner at that run's own target. The gate lets `search`, `info` and `result` run by
 * themselves and makes the person approve every `check` and `run`.
 *
 *   bxh-msf search "<words, or cve:2021-44228>"
 *   bxh-msf info   exploit|auxiliary <module>
 *   bxh-msf check  exploit|auxiliary <module> [NAME=value …]
 *   bxh-msf run    exploit|auxiliary <module> [NAME=value …]
 *   bxh-msf result <uuid>
 */
import fs from "node:fs";
import { fileURLToPath } from "node:url";

/** The request for the runner, from the command line. Throws with a line of usage when it is not one. */
export function readCommand(argv) {
  const [verb, ...rest] = argv;
  const kind = (t) => { if (t !== "exploit" && t !== "auxiliary") throw new Error("the module type is exploit or auxiliary"); return t; };
  const mod = (m) => { if (!/^[A-Za-z0-9_./-]{1,200}$/.test(m ?? "")) throw new Error("name the module as Metasploit does, e.g. multi/http/some_module"); return m; };
  if (verb === "search" && rest.length === 1) return { tool: "msf_search_modules", arguments: { query: rest[0], limit: 20 } };
  if (verb === "info" && rest.length === 2) return { tool: "msf_module_info", arguments: { type: kind(rest[0]), name: mod(rest[1]) } };
  if (verb === "result" && rest.length === 1) return { tool: "msf_module_results", arguments: { uuid: rest[0] } };
  if ((verb === "check" || verb === "run") && rest.length >= 2) {
    const options = {};
    for (const pair of rest.slice(2)) {
      const eq = pair.indexOf("=");
      if (eq <= 0) throw new Error(`options are NAME=value: ${pair}`);
      options[pair.slice(0, eq)] = pair.slice(eq + 1);
    }
    return { tool: verb === "check" ? "msf_module_check" : "msf_module_execute", arguments: { type: kind(rest[0]), name: mod(rest[1]), options } };
  }
  throw new Error('usage: bxh-msf search "<query>" | info <type> <module> | check <type> <module> [NAME=value …] | run <type> <module> [NAME=value …] | result <uuid>');
}

async function main() {
  let body;
  try { body = readCommand(process.argv.slice(2)); } catch (e) { process.stderr.write(`bxh-msf: ${e.message}\n`); process.exit(2); }
  const base = (process.env.BXH_RUNNER_URL || "http://runner:8790").replace(/\/+$/, "");
  const token = process.env.SCX_PROXY_TOKEN || "";
  let r;
  try {
    r = await fetch(`${base}/msf/v1/call`, {
      method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify(body), signal: AbortSignal.timeout(620_000),
    });
  } catch (e) { process.stderr.write(`bxh-msf: the runner could not be reached (${e.message})\n`); process.exit(1); }
  const text = await r.text();
  let out;
  try { out = JSON.parse(text); } catch { out = { error: { message: text.slice(0, 400) } }; }
  if (!r.ok) { process.stderr.write(`bxh-msf: ${out?.error?.message ?? `HTTP ${r.status}`}\n`); process.exit(1); }
  process.stdout.write(`${typeof out.result === "string" ? out.result : JSON.stringify(out.result, null, 2)}\n`);
  process.exit(out.ok ? 0 : 1);
}

// Run only as a program: the tests import the pure part.
if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url))) main();
