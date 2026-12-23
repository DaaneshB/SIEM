# Sensor integration

The two sensors this SIEM ingests from live in their own repositories:

- [DaaneshB/IPS](https://github.com/DaaneshB/IPS) — signature-based IPS
- [DaaneshB/CLI_lab](https://github.com/DaaneshB/CLI_lab) — `labctl` lab range

They are **not** vendored here. Duplicating two repositories that already
exist would make this one harder to review and guarantee the copies drift.
What is here instead:

| Path | What it is |
|---|---|
| `INTEGRATION.md` | every change made to each sensor, and why |
| `patches/IPS.patch` | applyable diff against `DaaneshB/IPS@main` |
| `patches/CLI_lab.patch` | applyable diff against `DaaneshB/CLI_lab@main` |
| `IPS/`, `CLI_lab/` | the changed files alone, readable without applying anything |

**This is a record of the first integration.** Both sensors carry these changes
on their working branches and have moved on since, so the patches and copies no
longer match them.

## Applying

```bash
git clone https://github.com/DaaneshB/IPS.git
cd IPS
git apply --stat  /path/to/SIEM/integration/patches/IPS.patch   # review first
git apply --check /path/to/SIEM/integration/patches/IPS.patch
git apply         /path/to/SIEM/integration/patches/IPS.patch
IPS_SIEM_EMIT=0 pytest        # 76 passed
```

Same shape for `CLI_lab` (`LABCTL_SIEM_EMIT=0 pytest`, 75 passed).

## The integration contract

Neither sensor gains a hard dependency on this project. Both run identically
with nothing listening on the ingest socket and `soc_core` uninstalled — that
is asserted by tests inside each sensor's own suite, not just here.

Transport order is **socket → Python import hook → log-only**, and the last
step is the sensor's original behaviour.
