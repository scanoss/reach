import { client } from "acme";

export function ask() {
  return client.ask("q");
}
