"""Which network the node is on, and whether a curator root may come from the environment there.

``read(client, environment, development)`` gives a ``signing.NodeNetwork``:

* *development* given (True/False): the caller already read the node's status; it is used as is.
* *environment* "" : the node's status is read here and is the answer; a status that cannot be
  read raises (the caller cannot tell which network it is on).
* *environment* given and *development* None: the status is read here, and the network counts as
  development only when the node reports that same id AND a known development network; a status
  that cannot be read counts as not development (fail closed: no root from the environment).

WHY: since review of a018bfda8f only the node's own status may make a network a development one
(``trust_anchors.NodeNetwork``); a caller that names an environment must not skip that question.

Usage::

    network = node_network.read(client, "base:84532")    # NodeNetwork("base:84532", development=…)
"""

from __future__ import annotations

from typing import Any, Optional

from ...kernel.signing import NodeNetwork


def read(client: Any, environment: str = "", development: Optional[bool] = None) -> NodeNetwork:
    if environment and development is not None:
        return NodeNetwork(environment, development)
    try:
        node = NodeNetwork.from_status(client.status())
    except Exception:  # any failure to read the status: could not tell (the node's client raises more than DkgError)
        if not environment:
            raise
        return NodeNetwork(environment, False)
    if not environment:
        return node
    return NodeNetwork(environment, node.development and node.environment == environment)
