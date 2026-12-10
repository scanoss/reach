import { client } from "acme";
import { run } from "shell";

function ask() {
  return client.make({ size: 1 });
}

function pass(cmd) {
  run(cmd);
}

export function main() {
  pass(ask());
}

export function parsed() {
  pass(JSON.parse(ask()));
}
