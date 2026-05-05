# Severity and status design (simple, professional)

The system keeps **two layers**: (1) **machine values** used in rules and OpenSearch filters, and (2) **presentation labels** for dashboards and reports.

## Severity

### Rule-level (`severity` on alerts)

Defined per rule in `detector/rules.json` (e.g. `high`, `medium`, `critical`). This is the **source of truth** for detection policy.

### Three-band rollup (`severity_band` on alerts)

For a **consistent UI** (Low / Medium / High) without losing the original severity:

| `severity` (from rule) | `severity_band` |
|------------------------|-----------------|
| `critical` | `high` |
| `high` | `high` |
| `medium` | `medium` |
| anything else / unknown | `low` |

Use **`severity_band`** in broad dashboard filters; keep **`severity`** for precise policy discussion (“this rule fires as critical”).

## Lifecycle status

### Stored values (`status` on alerts)

Analyst workflow (see `scripts/update_alert_lifecycle.py`):

- `new`
- `triaged`
- `investigating`
- `resolved`
- `false_positive`

### Display labels (`status_display` on alerts)

Human-readable strings for panels and exports:

| `status` | `status_display` |
|----------|-------------------|
| `new` | New |
| `triaged` | Under review |
| `investigating` | Under review |
| `resolved` | Resolved |
| `false_positive` | False positive (closed) |

**Note:** “Under review” deliberately maps two internal states (`triaged`, `investigating`) so managers see a simple funnel without losing audit granularity in the raw field.

## Keeping examiners happy

- Cite **`detector/rules.json`** for *why* a rule is high vs medium.
- Cite **`severity_band`** for *how* you simplified dashboards.
- Cite **`status` + `status_display`** for *workflow* vs *presentation*.
