import blackbox

bb = blackbox.connect()

settings = bb.settings.get()
print("mode:", settings.mode)
print("conversation text:", settings.conversation_text)
