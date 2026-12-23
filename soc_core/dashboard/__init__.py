"""The unified SOC dashboard.

Distinct from the dashboard that ships inside DaaneshB/IPS, which shows that
sensor's own view, tailing its own log. (DaaneshB/CLI_lab had one too, until
this one showed the same traffic.) This one reads the shared store, so it is the
only view that can show both sensors at once -- and the only one that can
correlate between them.
"""
