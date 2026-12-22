# Security Policy

## Supported versions

FocusFlow is a student portfolio project with a single release line. Security fixes are made on the
`main` branch only; the container images are rebuilt from `main`.

| Version | Supported |
| --- | --- |
| `main` (latest) | ✅ |
| older commits / image tags | ❌ |

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report privately through GitHub: open the repository's **Security** tab and click
**Report a vulnerability** (GitHub private vulnerability reporting). Please include:

* what is affected (backend API, frontend, Docker image, a workflow) and the commit or image tag,
* steps to reproduce or a proof of concept,
* the impact you expect.

Please do not test against other users' accounts or data, and do not run load or denial-of-service
tests against the live demo.

## What to expect

* An acknowledgement within **7 days**.
* An assessment and, if the report is confirmed, a fix or mitigation plan within **30 days**,
  depending on severity and complexity.
* Credit in the fix's notes or advisory, unless you prefer to stay anonymous.

The project is maintained in spare time, so these are goals, not guarantees.

## Scope

In scope: the code in this repository, its GitHub Actions workflows and the images built from it.
Out of scope: third-party services (Google Cloud, MongoDB Atlas, YouTube, GitHub) and upstream
dependencies – please report those upstream; Dependabot tracks their fixes here.

The protections that exist, and their limitations, are described in the
[Security section of the README](README.md#%EF%B8%8F-security).
