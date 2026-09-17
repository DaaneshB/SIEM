"""The unified SOC dashboard.

Distinct from the two per-sensor dashboards that ship inside DaaneshB/IPS and
DaaneshB/CLI_lab, which remain useful and untouched: each shows one sensor's
own view, tailing its own log. This one reads the shared store, so it is the
only view that can show both sensors at once -- and the only one that can
correlate between them.
"""
