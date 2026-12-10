import { run } from "shell";
import { f8, f9 } from "./chain.js";
import { g9 } from "./deep.js";
import { other } from "./other.js";

export function eightHops() {
  run(f8());
}

export function nineHops() {
  run(f9());
}

function fixed() {
  return "ls";
}

export function noSource() {
  run(fixed());
}

export function mixed() {
  run(f9() + other());
}

export function deepNoSource() {
  run(g9());
}

export function twoCuts(text) {
  run(g9() + text);
}

export function passChain() {
  twoCuts(f9());
}
