## What changes

<!-- One coherent change. Link the issue/improvement it implements. -->

## Limits and honesty checks

<!-- What does this deliberately NOT do? Any new network call, data leaving
     the machine, or assessment wording? Imported/source data must stay
     unverified; no automatic attribution. -->

## Tests

- [ ] New/changed behaviour covered by synthetic, offline tests
- [ ] Full suite passes locally (`python -m unittest discover -s tests -q`)
- [ ] `CHANGELOG.md` updated under *Unreleased*
- [ ] README updated if behaviour/limits/setup changed
- [ ] New UI strings in ES and EN
- [ ] No real indicators, case data, credentials or samples anywhere
- [ ] If shared behaviour changed: landed in `hunter-shared` first and
      the pin bumped here (full SHA); if `ui_states.py` changed:
      replicated identically in the other repos
