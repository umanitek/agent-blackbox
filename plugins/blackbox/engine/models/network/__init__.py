"""Network Shield's public records: its page (``network_records``), the machine and its traffic (``traffic_records``)
and the Exposure and Posture views (``exposure_records``). Moved here from ``engine/models`` by the folder alarm;
``engine.models`` re-exports every record, so callers import them from there as before.

Usage::

    from plugins.blackbox.engine import models
    models.NetworkTraffic, models.ExposureView, models.Freeze
"""
