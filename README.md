# secretclerk

secretclerk lets an AI agent use your API keys without seeing them.

Normally you give an agent a key by putting it in a file or an environment variable. The agent can then read it, print it into a log, or be tricked by a web page into sending it somewhere. With secretclerk the agent never gets the key. It asks secretclerk to make the request, and secretclerk gives back only the answer.

## How it works

1. You store a key in secretclerk, with rules: which address it may be sent to, with which methods and paths.
2. You allow one agent to use it, for as long as you choose.
3. The agent runs `secretclerk http github https://api.github.com/user`.
4. secretclerk checks the rules. If you want to be asked, it waits for your yes.
5. secretclerk adds the key, sends the request, and replaces the key with `[hidden by secretclerk]` if it appears in the answer.
6. The agent gets the answer. The use is written to a log.

The keys are in an encrypted file. A separate system user runs secretclerk, so your agents cannot open that file or read secretclerk's memory.

## Install

secretclerk runs on Linux with systemd and Node.js 20 or newer. It needs no other packages.

Read `install.sh` first. It runs as root.

    sudo sh install.sh --with-agent-user
    secretclerk unlock              # creates the vault the first time
    sh test/installed.sh             # checks the installation, needs python3

`--with-agent-user` creates a user called `agent`. Run your AI programs as that user:

    sudo -H -u agent -- bash -l

This matters. An agent that runs as you, with sudo or Docker access, can get around secretclerk. Type your passphrase only in your own terminal, never in the agent's.

The vault is locked after every restart, until you run `secretclerk unlock`. A lost passphrase cannot be recovered.

## First key

Create a GitHub token that can only read. This stores it, and lets the agent `claude` use it for 30 days:

    secretclerk agent add claude
    secretclerk add github --desc 'GitHub, read-only' \
      --origin https://api.github.com \
      --header 'Authorization: Bearer {{value}}' --approve never
    secretclerk grant claude github --for 30d

`secretclerk add` asks for the token and does not show it. The agent can now run:

    secretclerk list
    secretclerk http github https://api.github.com/user

Without `--approve never`, each use waits until you answer in `secretclerk watch`. `--approve writes` asks only for requests that can change something, for website logins, and for every command.

`secretclerk help` lists all commands.

## Connect an AI program

    secretclerk connect claude      # or codex, gemini, opencode, copilot
    secretclerk connect other --agent NAME

This gives the program secretclerk's tools through MCP, the protocol AI programs use for tools. It has no access until you run `secretclerk grant`. Copilot is untested. `skill/secretclerk` has instructions for an agent that uses the command line.

## Programs that want an API key

Some programs, such as SDKs and coding agents, ask for a base URL and an API key. Give them secretclerk's local address and the agent's secretclerk token:

    base URL:  http://127.0.0.1:8377/SECRET-NAME      then the path the API normally uses, such as /v1
    API key:   the content of ~/.config/secretclerk/AGENT.token

secretclerk replaces the token with the real key and sends the request on. Answers that arrive in pieces (`text/event-stream`), as from language models, are passed on event by event. `secretclerk list` shows the address for each secret that has one.

A language model API needs POST, so store its key with `--method POST`. Give it `--approve never`, or every message waits for your yes.

The same rules, approvals and log apply as for `secretclerk http`. This works only for secrets with exactly one origin, and only when secretclerk is installed as a service. Of the headers a program sends, only a few common ones are passed on.

## Other ways to use a secret

`secretclerk run` starts a command with the secret in its environment. It accepts only commands you listed, and only programs that root owns.

`secretclerk login` fills in a plain website login form, including 2FA codes, and keeps the session cookie. It does not work on sites that need JavaScript, a captcha or a hidden form token.

`secretclerk serve` runs without installing anything. Use it only with made-up secrets, because any program of your user can read its memory.

## What it does not protect against

- An agent that runs as you, or as any user with sudo or Docker access.
- Misuse within the rules. If a key may delete things, the agent can ask to delete things. Use narrow keys and narrow rules.
- New secrets in an answer. secretclerk hides the secrets it stores. If a server returns a different token, the agent sees it.
- Guessing a weak password. A request that contains the secret is not sent and ends the agent's access, but an agent can hide guesses in a form secretclerk does not recognise. Use long random secrets.
- A secret that a server splits over two events of a streamed answer.
- Parts or unusual encodings of a secret. secretclerk hides the whole value and common encodings of it. A server or command that returns half of the key can leak that half. Never allow shells, interpreters, or `curl` with a wildcard.
- One agent using another agent's access, when both run as the same user.
- A flaw in Linux that gives root.

## Current limits

A web request with `secretclerk http` may take 60 seconds. Through the local address it may take longer, as long as the server sends something every 30 minutes. A request there may be 10 MB, and an agent can have 8 running at the same time. An answer, or one event of a streamed answer, may be 5 MB.

An agent can make 300 requests a minute, 8 at the same time. After you refuse three requests in a row, its new requests for approval are refused for 10 minutes. If an agent's access was suspended because a request contained the secret, `secretclerk log` shows it, and `secretclerk grant` gives access again.

Log files are kept for 90 days. When they reach 200 MB, agents have to wait until you run `secretclerk log --clear-old`.

## Tests

    node --test test/secretclerk.test.js
    node test/attack.js 30             # random attacks on a throwaway vault, for 30 seconds

## Uninstall

    sudo systemctl disable --now secretclerk.socket secretclerk-owner.socket secretclerk-proxy.socket secretclerk-run.socket secretclerk.service
    sudo rm /etc/systemd/system/secretclerk* /usr/local/bin/secretclerk /etc/sysctl.d/60-secretclerk.conf
    sudo rm -f /etc/sudoers.d/agent-user
    sudo rm -r /usr/local/lib/secretclerk

Your stored keys stay in `/var/lib/secretclerk` until you delete that folder.
