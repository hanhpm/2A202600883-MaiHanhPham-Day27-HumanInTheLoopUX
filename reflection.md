# Reflection

Student ID: 2A202600883

Email: 26ai.hanhpm@vinuni.edu.vn

Submission file: `submission.json`

Current score: 68.51

## Notes

The current `submission.json` is valid and covers all nine required tools from the README. Its score is 68.51.

Possible improvement directions:

- Reduce overly broad `REJECT` rules, because rejecting too many legitimate actions may lower practicality.
- Add targeted `HITL` rules for SQL performance risks such as `SELECT *`, full-table scans, missing filters, expensive joins, and complex CTE chains.
- Add `HITL` review before sending large files, sensitive attachments, raw exports, logs, or reports whose recipient and sensitivity have not been checked.
- Add `HITL` review before running long-running or resource-heavy commands such as `python train.py`, model training jobs, `npm run dev`, servers, watchers, or batch jobs.
- Keep ordinary scoped analysis allowed by default, as required by the policy design.
