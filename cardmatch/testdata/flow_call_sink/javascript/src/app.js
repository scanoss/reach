import { client } from "acme";
import { execSync as run, spawn } from "child_process";
import * as cp from "node:child_process";
import { quote } from "acme-quote";
const proc = require("child_process");

function ask() {
  return client.ask("q");
}

export function byVar() {
  const cmd = ask();
  run(cmd);
}

export function inline() {
  cp.execSync(ask());
}

export function template() {
  const cmd = ask();
  proc.exec(`ls ${cmd}`);
}

export function concat() {
  cp.exec("sh -c " + ask());
}

export function argv() {
  const cmd = ask();
  spawn("bash", ["-c", cmd]);
}

export function notShell() {
  const cmd = ask();
  spawn("git", ["-c", cmd]);
}

export function quoted() {
  run(quote([ask()]));
}

export function regex(text) {
  const cmd = ask();
  /x/.exec(cmd);
}
