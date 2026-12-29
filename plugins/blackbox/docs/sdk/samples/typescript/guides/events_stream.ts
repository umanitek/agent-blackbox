import { existsSync, readFileSync, writeFileSync } from "node:fs";
import * as blackbox from "@umanitek/blackbox";

const SAVED = "events.cursor";

const bb = await blackbox.connect();
const cursor = existsSync(SAVED) ? readFileSync(SAVED, "utf8").trim() : null;

const stream = bb.events.stream({ cursor });
let count = 0;
for await (const event of stream) {
  count += 1;
  if (event.kind === "gap") {
    console.log("Some events were missed while this program was away.");
  } else {
    console.log(`${event.kind}: ${event.summary}`);
  }
  writeFileSync(SAVED, event.cursor, "utf8");
  if (count === 3) stream.close();
}
