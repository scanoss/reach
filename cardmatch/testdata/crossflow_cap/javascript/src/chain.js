import { client } from "acme";

export function f1() {
  return client.make({ size: 1 });
}

export function f2() {
  return f1();
}

export function f3() {
  return f2();
}

export function f4() {
  return f3();
}

export function f5() {
  return f4();
}

export function f6() {
  return f5();
}

export function f7() {
  return f6();
}

export function f8() {
  return f7();
}

export function f9() {
  return f8();
}
