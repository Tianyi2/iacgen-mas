# Claude vs Gemini: key numbers

- CloudFormation: passItr@15 Claude 98.4 vs Gemini 99.2 (only Claude 1, only Gemini 3, McNemar p = 0.625); Claude passes earlier in 81 scenarios, Gemini in 31 (sign test p = <0.001).
- Terraform: passItr@15 Claude 100.0 vs Gemini 99.6 (only Claude 1, only Gemini 0, McNemar p = 1.000); Claude passes earlier in 181 scenarios, Gemini in 11 (sign test p = <0.001).
- CFN DeepSeek-V4-Flash: unchanged resubmissions 6.5% of 711 repair turns; pass after unchanged 13.0% vs after a change 28.3%; failed runs stalled 2/3.
- CFN GLM-5.3-Flash: unchanged resubmissions 8.7% of 812 repair turns; pass after unchanged 9.9% vs after a change 23.4%; failed runs stalled 5/15.
- CFN Gemini-3.8-Flash: unchanged resubmissions 5.5% of 275 repair turns; pass after unchanged 40.0% vs after a change 44.4%; failed runs stalled 1/2.
- CFN Claude-Opus-5.5: unchanged resubmissions 20.3% of 192 repair turns; pass after unchanged 7.7% vs after a change 57.0%; failed runs stalled 3/4.
- TF DeepSeek-V4-Flash: unchanged resubmissions 10.5% of 525 repair turns; pass after unchanged 1.8% vs after a change 29.4%; failed runs stalled 1/4.
- TF GLM-5.3-Flash: unchanged resubmissions 8.8% of 714 repair turns; pass after unchanged 14.3% vs after a change 28.1%; failed runs stalled 1/4.
- TF Gemini-3.8-Flash: unchanged resubmissions 4.7% of 556 repair turns; pass after unchanged 0.0% vs after a change 49.0%; failed runs stalled 0/1.
- TF Claude-Opus-5.5: unchanged resubmissions 6.6% of 106 repair turns; pass after unchanged 28.6% vs after a change 56.8%; failed runs stalled 0/0.
