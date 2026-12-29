"""The Overview screen's public records: its summary (``overview_records``: ``overview.get``) and the activity trail
(``activity_records``: ``activity.recent``). Moved here from ``engine/models`` by the folder alarm; ``engine.models``
re-exports every record, so callers import them from there as before.

Usage::

    from plugins.blackbox.engine import models
    models.Overview, models.ActivityEntry
"""
