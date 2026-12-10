import { client } from "acme";

export function other() {
  return client.make({ size: 2 });
}
