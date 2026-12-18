# Security policy

## Reporting a vulnerability

Report a vulnerability privately, through GitHub's private vulnerability reporting: open the **Security** tab of this repository and choose **Report a vulnerability**. Only the maintainers can read the report.

Do not open a public issue, pull request or discussion about a vulnerability that is not fixed yet.

Please include:

- the commit of this repository, or the app and its version, where you found it;
- what an attacker needs, what they get, and the steps to reproduce it;
- any proof of concept, logs or screenshots.

We answer as soon as we can, keep you updated while we work on a fix, and credit you in the release notes if you want us to.

## Supported versions

An app that uses the core pins a commit of this repository. A fix lands on `main` and reaches users through a new release of each app that uses it. Only the latest release of each app gets security fixes.

## Scope

This repository holds the code that the Code Shesh apps share: the vault, the codes, import and export, policy verification and the sync transport. A vulnerability in a Code Shesh app, the website or the server can be reported the same way, in the repository of that app or here.
