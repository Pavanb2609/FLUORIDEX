<!-- Thanks for contributing to FLUORIDEX! Please fill out the sections below. -->

## Summary

<!-- What does this PR change, and why? -->

## Related issue

<!-- e.g. Closes #123 -->

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Refactor / cleanup
- [ ] Documentation
- [ ] Tests

## Testing

- [ ] `pytest` passes with no hardware attached
- [ ] `cd harness && make test` passes (if harness touched)
- [ ] `make test-asan` passes (if harness logic touched)
- [ ] Frontend builds (if frontend touched)

<!-- Describe how you tested the change. -->

## Safety checklist

- [ ] I did not remove or weaken the live-trigger safety gates (`--execute`, MAC confirmation, root check, single target)
- [ ] Any new protocol constants are verified against AOSP source or the Bluetooth Core Spec (cited in a comment)
- [ ] This change stays within authorized, lawful security research

## Notes for reviewers

<!-- Anything else the reviewer should know. -->
