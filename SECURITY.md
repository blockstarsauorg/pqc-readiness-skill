# Security policy

## Reporting a problem

If you find a security problem in this project, for example a way the scanner or report could
leak a secret, please report it privately:

1. Open the repository's **Security** tab on GitHub.
2. Choose **Report a vulnerability**.

Please do not open a public issue for a security problem. Include the version (see
`CHANGELOG.md`), what you ran, and what happened.

## What this project does and does not do

- The scanner only reads files in the folders you point it at. It does not change them.
- The probe and outbound checks perform ordinary TLS and SSH handshakes and send no application data.
- Nothing is sent to any third party. The scripts make no network connection other than to the
  endpoints you name.
- Output is redacted, but no redaction is perfect. Review a report before sharing it outside your
  organisation.

## Supported versions

Only the latest release is looked at. This is a volunteer project provided as is: there is no
guaranteed response time and no obligation to fix a reported problem.
