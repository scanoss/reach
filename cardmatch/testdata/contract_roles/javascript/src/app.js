import { client } from "acme";
import { run } from "shell";
import { q } from "acme-sql";

export function main() {
  const text = client.make({ size: 1 });
  run(q.raw(text));
}
