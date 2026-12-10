import { run } from "shell";
import { ask } from "./ask";

function pass(cmd) {
  run(cmd);
}

export function main() {
  pass(ask());
}

export function parsed() {
  pass(JSON.parse(ask()));
}
