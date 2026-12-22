# Head-to-head on sites with known components

Real sites, 3 sites, not a benchmark of arbitrary sites. Ground truth: the `true_components` of `real_sites.yaml` (versions read from the running software), not this project's rules.

| Detector | Component found | Right version | Wrong version | Detections outside the list |
|---|---|---|---|---|
| project | 5/6 (83%, 44%-97%) | 4/6 (67%, 30%-90%) | 0 | 4 |
| project+retire | 5/6 (83%, 44%-97%) | 4/6 (67%, 30%-90%) | 0 | 4 |
| wappalyzer | 4/6 (67%, 30%-90%) | 4/6 (67%, 30%-90%) | 0 | 7 |

Brackets: Wilson 95% interval in the JSON file. Detections outside the list are NOT counted as errors: the list is not everything a site runs. Use the label sheet to measure their precision.

* Wappalyzer rules: 7744 technologies; 9971 html/meta/dom/js/url rules were not used because the extension does not capture the page body. Cookie rules that need a cookie value were not used either.
