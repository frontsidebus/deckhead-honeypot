<!-- Say what changes and why, in plain sentences. Link the issue if there is one. -->

## What and why


## How it was checked

<!-- Commands you ran and what they showed. `make check` runs what CI runs. -->


## Effect on a running fleet

<!-- Tick what applies. These decide how the change has to be rolled out. -->

- [ ] Changes the sensor bundle (`sensor/`, `apps/decoy/`, `lib/`) or sensor user_data: **every sensor is replaced** on the next deploy
- [ ] Changes `terraform/bootstrap`: it has to be applied by hand **before** this is merged
- [ ] Renames or moves a Terraform resource (a `moved` block is included)
- [ ] Changes an interface in `ARCHITECTURE.md` (every consumer is updated in this pull request)
- [ ] Changes a decoy or bait text (`ARCHITECTURE.md` section 8 and `docs/decisions.md` entry 7 still hold)
- [ ] None of the above

## Checklist

- [ ] No real domain, address, account id, name, email address, token or key anywhere in the diff (`make sanitized`)
- [ ] Tests added or updated; `make check` passes
- [ ] Anything downloaded is pinned by version and checksum; new actions are pinned by commit SHA
- [ ] Documentation and runbooks say what the code now does
