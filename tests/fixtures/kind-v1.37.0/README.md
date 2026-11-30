Real kubectl v1.37.3 output against kind v0.33.0 / kindest/node v1.37.0, captured by
`scripts/capture_kind_fixtures.py` (uids, timestamps and managedFields removed).
Used by tests/test_kind_fixtures.py to check the runtime decision rules on real text.

`agnhost-connect.json` holds `agnhost connect` output (agnhost 2.66.1) for an open port, a port
blocked by a NetworkPolicy on kindnet and a closed port, captured with `--agnhost`; pod IPs are
replaced by POD_IP. Used by tests/test_review_v02.py (probe classification).
