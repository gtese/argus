# Argus risk demonstration fixture

`seed-risk-demo.sql` inserts one clearly named synthetic asset,
`risk-demo-01.tri.local`, with seven data-risk events and four inventory
records. The scenarios cover:

- browser upload to a cloud drive;
- `git push` to an external code host;
- a Python/AI-assistant HTTPS upload;
- a chip R&D fingerprint match;
- a full-size SFTP file return;
- an RDP file-channel return;
- a critical credential match at the plaintext upload boundary.

All domains use the reserved `.invalid` suffix, all external addresses use
documentation ranges, and all accounts use the `demo_*` prefix. The fixture
does not contain real credentials, customer data or restricted-directory
paths.

This pilot fixture writes directly to the Argus database so the events appear
in the existing posture, alert, content and remote-return views. It is
deliberately unsigned and must not be treated as genuine endpoint evidence.
Every run refreshes the relative timestamps and records a `demo.seed` entry in
`admin_audit`.

On the control node, run as the PostgreSQL administrator:

```sh
sudo -u postgres psql -d argus -v ON_ERROR_STOP=1 -f seed-risk-demo.sql
```
