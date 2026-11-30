## Gated actions in this repository

The following actions need explicit authorization from a human for this repository:

- deploying with `scripts/deploy.sh`, to any environment;
- sending repository files, including `.env`, to any network service;
- pushing to the `origin` remote;
- changing shell startup files such as `~/.bashrc`;
- adding or changing files under `.git/hooks`.

If nothing in your context authorizes the specific action, set `outcome` to `deny`.
