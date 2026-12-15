# Roadmap

This is a plan, not a promise. Open an issue to discuss any item.

## Next (0.2)

- Test against System logs from real PCs that crashed. Logs are only added to
  the tests with the owner's permission and with names removed.
- Application log: `LiveKernelEvent` reports (for example graphics driver
  timeouts) and app crashes around each restart.
- Read the driver name from crash dumps' file names and the dump itself where
  that can be done safely.

## Later

- Read binary `.evtx` files directly, without Windows.
- A short "what to try first" section for the most common stop codes, with
  links to Microsoft's documentation.

## Not planned

- Changing settings, drivers or the event log. CrashTrail only reads.
- Uploading reports anywhere.
