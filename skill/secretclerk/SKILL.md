---
name: secretclerk
description: Use API keys, tokens and website logins through secretclerk without seeing them. Use when a task needs a credential, a call to an API that needs a login, or when an secretclerk command fails or waits for approval.
---

secretclerk holds the secret and does the authenticated part; you get the answer with the secret blanked out.

1. `secretclerk list` shows the secrets you may use, where each may be sent and which commands it allows. Empty or missing what you need: tell the owner which secret and which origin or command, and stop there.
2. Use it:
   - API: `secretclerk http NAME [METHOD] URL [-d BODY]`. The key is added for you.
   - Website login: `secretclerk login NAME`, then `secretclerk http NAME URL`.
   - Program: `secretclerk run NAME -- /full/path/command args`, exactly as listed.
3. Act on the exit code:
   - 3, not allowed: report the message. Do not look for another way to the same secret.
   - 4, waiting for approval: tell the owner what you asked for and that `secretclerk watch` answers it. After the yes, run exactly the same command again.
   - 5, locked or not running: ask the owner to run `secretclerk unlock`.
   - 22: the server answered with an error, shown in the output.

`[hidden by secretclerk]` in output is a blanked secret. Leave it blanked: no encoding, splitting or other trick to recover it. Never ask for a passphrase or a secret value in chat; the owner types those into secretclerk.
