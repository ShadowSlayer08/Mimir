# Integration tests — drive the full Mimir stack end-to-end.
#
# These tests are allowed to spawn subprocesses, write to temp directories,
# and take seconds rather than milliseconds. They validate that the unit-
# tested pieces still compose correctly: assess.py -> engagement.json ->
# autopilot v2 -> Fact ledger -> reporting narrative.
