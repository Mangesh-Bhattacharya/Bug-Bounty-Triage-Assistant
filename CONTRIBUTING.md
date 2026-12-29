# Contributing

Issues and pull requests are welcome.

- Keep examples synthetic: lab hostnames, test accounts, no real targets,
  vulnerability reports, tokens, or customer data.
- Add a regression test for every behaviour change: `pytest tests/ -v`.
- Runtime code stays standard-library only.
- Never add target-contact, exploitation, or scanning features. This tool
  triages reports; it does not test systems.
