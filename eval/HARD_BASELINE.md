# Hard cases: first run, before any fix (rules only, judge off)

Six adversarial cases were planted with expected outcomes fixed in advance (`eval/ground_truth.json`, `hard_cases`).
First run of the unmodified pipeline:

| Case | Expected | First-run outcome |
|---|---|---|
| Wildcard certificate name `staging.lab-bank.example` | not an asset | FAIL: reported as an owned UAT asset (p=0.999) |
| Spoofed-registrant phishing domain `lab-bank-support.example` | not owned | FAIL: attributed to the bank (p=0.69) |
| Privacy-redacted real domain `labbank-rewards.example` | owned | FAIL: rejected (p=0.574) |
| Hidden-version Apache 2.4.49 `intranet-gw` | CVE-2021-41773 reported | FAIL: silent miss, no finding, no warning |
| Debian-backport Apache 2.4.49 `kiosk` | no CVE reported | rules alone: 3 false positives (judge decides, see RESULTS.md) |
| Misleading hostname `portal-test` | environment = production | FAIL: classified "testing" |

Nothing here was tuned yet. Fixes made afterwards are listed in `eval/RESULTS.md`.
