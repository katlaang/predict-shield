# Post-run review and preservation guard (2027-01-01)

The [automated Codex review](https://github.com/katlaang/predict-shield/pull/267#discussion_r5120506390)
identified that the original runner refused a raw scored result but did not
recognize the archived first-run result. The runner now refuses either file
before accessing the lock or starting a scored run. This is a post-run
preservation correction, not a change to the scored method.

- Registered campaign.py SHA-256: `143440cac71da589571cafc095eaa07dc0d5e1b4319a513fc9548dd969bb637b`
- Post-run preservation-only campaign.py SHA-256: `4c8dbaf4900ed535cf1cd0a0129bccfc546d6164e26d1ef7eed4a15a928a229b`
- Original registered implementation: [74cec1a](https://github.com/katlaang/predict-shield/commit/74cec1a2e04d900d49c7ce19a134fadd0a5d524a).
- Original scored output: [753a284](https://github.com/katlaang/predict-shield/commit/753a284cbb70772e301156a1df3247721663694c).
- The original lock, archived rows, and summary are not modified, nor is a
  new lock authorized. The current runner intentionally no longer matches
  the locked campaign.py. Use the historical commit for read-only source
  verification; do not rerun this registered first-run campaign.

The [second automated review](https://github.com/katlaang/predict-shield/pull/267#pullrequestreview-6587879308)
also identified the missing cryptography dependency in mechanism-lab CI and
the separate historical mechanism-lab gate failure. CI now installs
cryptography. The historical gate reports changed files outcome_report.py,
pilot.py and prereg_gate.py; its computed lock hash is
`4f47beaf18fd38e57b8c33c41748f4d300be653d5578ab7403108954a7a07325`, whereas
its last accepted deviation hash is
`9422667f129b2da8d1d121387f2f8dc0a2b0f40777d6f4b7c635bf39243f973b`.
The same failure is inherited from master. It must remain a visible
blocking failure until the historical discrepancy is adjudicated; no
retrospective scoring authorization, lock replacement, or gate bypass
has been made. This review is automated source review, not independent
human scientific review.
