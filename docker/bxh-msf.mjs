#!/usr/bin/env node
/**
 * bxh-msf: ask the person's own Metasploit something, through the runner.
 *
 * This program holds no Metasploit token, never talks to Metasploit, and decides nothing. It
 * hands the runner the words it was run with, and the runner reads them itself: the same words
 * the gate read and, for a check or a run, the same words a person approved. Reading
 * Metasploit's catalogue needs no approval. A check or a run is sent on only when a person has
 * just approved this exact command line in a run started in owned-target mode, and it goes to
 * that run's target and nowhere else.
 *
 *   bxh-msf search "<words, or cve:2021-44228>"
 *   bxh-msf info   exploit|auxiliary <module>
 *   bxh-msf check  exploit|auxiliary <module> [NAME=value …]   tests without exploiting
 *   bxh-msf run    auxiliary scanner/<module> [NAME=value …]   scanners only
 *   bxh-msf result <id>
 */
import fs from "node:fs";
import { fileURLToPath } from "node:url";

export const USAGE = 'usage: bxh-msf search "<query>" | info <type> <module> | check <type> <module> [NAME=value …] | run auxiliary scanner/<module> [NAME=value …] | result <id>';

async function main() {
  const argv = process.argv.slice(2);
  if (argv.length < 2) { process.stderr.write(`bxh-msf: ${USAGE}\n`); process.exit(2); }
  const base = (process.env.BXH_RUNNER_URL || "http://runner:8790").replace(/\/+$/, "");
  let r;
  try {
    r = await fetch(`${base}/msf/v1/call`, {
      method: "POST", headers: { Authorization: `Bearer ${process.env.SCX_PROXY_TOKEN || ""}`, "Content-Type": "application/json" },
      body: JSON.stringify({ argv }), signal: AbortSignal.timeout(620_000),
    });
  } catch (e) { process.stderr.write(`bxh-msf: the runner could not be reached (${e.message})\n`); process.exit(1); }
  const text = await r.text();
  let out;
  try { out = JSON.parse(text); } catch { out = { error: { message: text.slice(0, 400) } }; }
  if (!r.ok) { process.stderr.write(`bxh-msf: ${out?.error?.message ?? `HTTP ${r.status}`}\n`); process.exit(1); }
  process.stdout.write(`${typeof out.result === "string" ? out.result : JSON.stringify(out.result, null, 2)}\n`);
  process.exit(out.ok ? 0 : 1);
}

// Run only as a program.
if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url))) main();
