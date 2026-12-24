import blackbox

bb = blackbox.connect()

change = bb.settings.update(mode="audit")
if change.applied:
    print("applied at once")
else:
    print("waiting for the person:", change.approval.summary)
    change = change.wait(timeout=120)
    print("after their yes, mode is:", change.value.mode)
