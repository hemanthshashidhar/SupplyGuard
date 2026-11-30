# Risk prioritization

| Input | Points |
|---|---|
| Source severity | Unknown 20, low 15, medium 40, high 65, critical 80 |
| High detection confidence | 5 |
| Published advisory match | 5 |
| Operator marks project sensitive | 5 |
| Newly observed against a supplied baseline | 5 |

The priority is the sum of these terms, from 15 to 100 for supported inputs. Unknown severity receives a modest triage weight. It never satisfies a severity threshold by itself. Findings expose every contribution. Fingerprint order breaks ties. Policy evaluation reads severity separately.

For example, an existing high-confidence high-severity eval observation in a sensitive project scores 75. Its source severity remains high. OSV database-specific severity is retained when it maps to the supported scale. CVSS vectors supplied in the record's severity array are preserved separately. SupplyGuard does not compute CVSS, reachability or exploitation probability.
