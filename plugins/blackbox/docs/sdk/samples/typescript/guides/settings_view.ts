import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect();

const settings = await bb.settings.get();
console.log("mode:", settings.mode);
console.log("conversation text:", settings.conversation_text);
