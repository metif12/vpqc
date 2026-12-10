## Linked Issue
<!-- Required by Danger.js: link the discussed GitHub issue (e.g., Closes #123). -->
Closes #

## Summary
<!-- What does this PR change and why? -->

## Verification
- [ ] `python3 tools/check_isolation.py`
- [ ] `python3 tools/audit_public_docs.py --summary` (`missing_public_docs=0`)
- [ ] `v -no-parallel -cc gcc fmt -verify .`
- [ ] Scoped package tests (`./bin/test`)
