# print-mcp

A very small server that lets Claude see the printers on your network and print to them. You sign in once from Claude, and then
"print this" works.

It runs on a Linux machine whose [CUPS](https://openprinting.github.io/cups/) already knows the printers. CUPS finds them, converts
files for them and keeps the queues; this only passes Claude's requests on. If that machine can print to it, so can Claude.

| Claude can | |
|---|---|
| `list_printers` | see each printer, whether it is working, and whether it prints in color or on both sides |
| `list_jobs` | see what is waiting, and how its own jobs went. Titles of other people's jobs stay private |
| `print_text` | print plain text |
| `print_file` | print a PDF, JPEG or PNG of up to 50 MB: copies, both sides, color, page ranges |
| `cancel_job` | stop a job it sent, and no one else's |

The code is `server.py` (printers, tools, uploads) and `signin.py` (whose token is this?).

## How it is kept safe

- **Sign-in.** Every request needs a token from your sign-in service, made for this server's own address, for a verified email address
  on your list. A token made for another server doesn't work here. Removing someone from the list takes effect at once.
- **Files.** A file arrives through a link that works once, for 10 minutes, for one printer. PostScript and everything else that
  isn't a PDF, JPEG, PNG or plain text is refused.
- **The home network.** The container reaches CUPS through its socket, so it needs no access to the network the printers are on.
- **CUPS.** The container runs as a user number that no account has, so CUPS lets it print but not change settings. Don't run it as
  root or as yourself.

It keeps nothing, and its log holds only job numbers, printers and first names from your list.

## Set it up

You need Docker with Compose, and CUPS on the same machine.

**1. Printers.** `lpstat -e` lists what CUPS can see. With `cups-browsed` running, shared printers appear by themselves. To add one by hand:

    sudo lpadmin -p Office -E -v ipp://<printer>/ipp/print -m everywhere

Then try it from the container. This needs no sign-in:

    docker build --target test .                                          # the tests
    mkdir -p config
    docker compose build print
    docker compose run --rm print python server.py printers
    docker compose run --rm print python server.py test Office            # prints one line

**2. An https address.** Claude connects from the internet. `compose.yml` can make one with Tailscale Funnel, as a machine of its own
called `print`. In the Tailscale access rules, allow Funnel for its tag, which can't reach your other machines unless a rule says so:

    "tagOwners": {"tag:print": ["autogroup:admin"]},
    "nodeAttrs": [{"target": ["tag:print"], "attr": ["funnel"]}]

Then `docker compose run --rm door-sign-in`, and open the link it shows. The address is `https://print.<your tailnet>.ts.net/mcp`. With an
https proxy of your own instead, publish port 8040 to it and leave `door` out.

**3. Sign-in.** Use any OAuth service that Claude can register with and that signs access tokens (JWT) with the requested `resource` as
their audience. With WorkOS AuthKit: add the address from step 2 as a Resource Indicator, and turn on Client ID Metadata Documents. Then
write `config/config.json`, readable by everyone (`chmod 644`):

    {"oauth": {"issuer": "https://...", "resource": "https://print.<your tailnet>.ts.net/mcp",
               "people": {"an email address": "a first name, for the log"}}}

If another MCP server of yours keeps the same settings, copy them. One sign-in service can serve both, but each has its own address:

    ./copy-sign-in <its settings file> https://print.<your tailnet>.ts.net/mcp

**4. Start.** `docker compose up -d`. After changing `issuer` or `resource`, `docker compose restart print`.

**5. Claude.** Add a custom connector with that address, and sign in.

`.env` can hold `PRINT_NAME` (the Tailscale name), `PRINT_TAG` (its tag) and `PRINT_BRIDGE` (the name of the Docker network's
interface, for firewall rules).

## Limits

- "Completed" means that the printer took the job, not that the paper came out.
- Text is printed in a fixed-width font. For anything with a layout, Claude makes a PDF.
- In the Claude apps, the workspace where Claude makes files may not be allowed to reach this address. Then Claude can print text, and
  only files small enough to fit in a message. Claude Code sends files of up to 50 MB.
