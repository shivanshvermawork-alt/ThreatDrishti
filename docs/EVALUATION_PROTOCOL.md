# How to evaluate detection without grading your own homework

The rules in `tech_rules.json` and the fixtures were written by the same person, so a score on the
fixtures says the code runs, not that detection works. Two sources of truth that this project did
not write:

1. **Sites you own, with the versions read from the running software.** `evaluation/real_sites.yaml`
   already holds these (`docker exec ... -v`). Each component has an outcome: correct, wrong,
   not observed, missed.
2. **A human label sheet.** For detections outside that list, a person marks each claim right or
   wrong, so precision can be measured.

## Run it

```
python evaluation/run_real_sites.py                          # collect telemetry from your own sites
python evaluation/headtohead.py fetch-wappalyzer             # downloads GPL rule files; not shipped
python evaluation/headtohead.py run --out docs/HEAD_TO_HEAD.md
python evaluation/headtohead.py label-sheet --out evaluation/labels.csv
# open labels.csv, fill the "correct" column with y or n (version must be right too)
python evaluation/headtohead.py score-labels evaluation/labels.csv
```

## Rules for the labels

* Label from the running software or its own admin page, not from this tool's output.
* Mark `y` only when product AND version are right. A right product with a wrong version is `n`.
* Leave a row blank when you cannot tell. Blank rows are not scored.
* Label before you look at the numbers. Do not re-label after seeing them.
* Only label sites you own or have written permission to test.

## What you may claim

* "On N sites with known components, X of Y components found, Z with the right version" with the
  interval in the JSON file. Say N.
* Never "X% accurate" without N. Never precision from the true-components list alone.
* Wappalyzer here runs on header, script-URL and cookie-name rules only, because that is all the
  extension captures. Say so whenever you show the comparison.
