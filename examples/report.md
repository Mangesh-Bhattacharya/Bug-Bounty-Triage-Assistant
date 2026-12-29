# IDOR in synthetic lab invoice download

Asset: https://lab.example.test/invoices
Vulnerability Type: IDOR
Reporter: synthetic-researcher
CVSS 3.1: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N

## Description
Synthetic lab only: changing an invoice identifier returns another test
account's synthetic invoice because ownership is not checked on the server.

## Steps to Reproduce
1. Sign in to the synthetic lab as test user A.
2. Open test user A's synthetic invoice.
3. Change the identifier to test user B's synthetic invoice identifier.

## Evidence
Redacted lab capture with synthetic data only.

## Expected Result
Access denied for another account's invoice.

## Actual Result
The other synthetic invoice is returned.

## Environment
Synthetic lab build 0.1.0
