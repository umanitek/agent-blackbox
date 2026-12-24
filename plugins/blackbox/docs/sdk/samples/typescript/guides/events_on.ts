import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect();

await new Promise<void>((done) => {
  const subscription = bb.events.on("finding", (event) => {
    console.log("new finding:", event.summary);
    subscription.cancel();
    done();
  }, { cursor: null });
});
