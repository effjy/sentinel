# Contributing to Sentinel

Start with a short description of the behavior you want to change. For
security-sensitive issues, follow the [private reporting policy](SECURITY.md#reporting-a-vulnerability).
Keep personal rules, audit logs, IP addresses, command lines and exported
reports out of public issues. The [preview](README.md#try-the-preview) is a
good source of screenshots with simulated data.

## Local development

1. Install the [development dependencies](docs/DEVELOPMENT.md#prerequisites)
   and create a topic branch from `main`.
2. Build and run the checks as a normal user. Use a fresh checkout for packaging.
3. Add a focused regression test when changing behavior. Update the relevant
   guide for any visible change.

```sh
make -j2 all
make verify-hardening verify-units
make test-unit
make test-ui
make test-release-artifacts test-install-bundle test-provenance-replay
```

The GUI checks use Xvfb and local sockets. The [development guide](docs/DEVELOPMENT.md)
also covers the broader suite and separate kernel tests. Never activate the
firewall or run a privileged test on a shared CI runner.

## Pull requests

Explain what users will observe, how you tested it and what remains untested.
For changes to privileges, decision scope or saved policy, describe the impact
on existing users and recovery. Keep generated archives and binaries out of
Git. When editing the UI, include a screenshot using sample data.
