import { client } from "acme";

function ask() {
  return client.ask("q");
}

export function bare() {
  eval(ask());
}

export function held(vm) {
  vm.eval(ask());
}

export function ctor() {
  Function(ask());
}

export function global() {
  globalThis.eval(ask());
}
