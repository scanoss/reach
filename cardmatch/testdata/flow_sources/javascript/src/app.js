import { client } from "acme";
import { run } from "shell";

function makeSized() {
  return client.make({ size: 1 });
}

function makePlain() {
  return client.make({ color: "red" });
}

function ask() {
  return client.ask("q");
}

export function runAll() {
  run(makeSized());
  run(makePlain());
  run(ask());
}
