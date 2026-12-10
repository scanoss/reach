import { client } from "acme";

export function g1() {
  return client.fetch();
}

export function g2() {
  return g1();
}

export function g3() {
  return g2();
}

export function g4() {
  return g3();
}

export function g5() {
  return g4();
}

export function g6() {
  return g5();
}

export function g7() {
  return g6();
}

export function g8() {
  return g7();
}

export function g9() {
  return g8();
}
