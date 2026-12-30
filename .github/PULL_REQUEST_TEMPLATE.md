## Summary
<!-- Briefly describe what this PR changes and why. -->

## Checklist
- [ ] Zero new runtime dependencies added (`package.json` `dependencies` and `sdk/python/pyproject.toml` `dependencies` stay empty)
- [ ] `npm run typecheck` passes with zero errors
- [ ] `npm test` passes
- [ ] `python3 -m unittest discover -s sdk/python/tests -v` passes (if touching NX rules, digest logic, or Python SDK)
- [ ] Added or updated regression tests for the change
