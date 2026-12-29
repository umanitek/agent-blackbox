import threading

import blackbox

bb = blackbox.connect()
done = threading.Event()


def show(event):
    print("new finding:", event.summary)
    done.set()


subscription = bb.events.on("finding", show, cursor=None)
done.wait(timeout=10)
subscription.cancel()
