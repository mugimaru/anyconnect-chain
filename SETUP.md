# AnyConnect Chain: setup guide

Give your Amnezia VPN users access to your company network through a Cisco AnyConnect VPN that your server keeps connected.

```text
                                  ┌→ company networks → AnyConnect gateway → company
Amnezia client → your server (A) ─┤
                                  └→ everything else  → directly from A, as today
```

Clients keep the same Amnezia configs. With chaining on:

- **Company sites and servers work** by their full names (e.g. `https://wiki.corp.example.com`). Only the networks your VPN gateway announces go through the VPN.
- **Everything else is unchanged.** It still exits from VM A, and the company never sees those lookups.
- **When the VPN session expires**, company access stops until someone logs in again. Everything else keeps working.
- **The Amnezia container isn't touched.** The tool only adds routing and firewall rules next to it, and removes them on `off` or `uninstall`.

> **Status:** version 2.1.0. Setup, login and `on` have passed on a real server; `dns all` is new and not yet tried there.

**Time needed:** about 20 minutes, plus a re-login whenever the VPN session expires (often every 12 hours).

---

## 1. Before you start

### You need

| What | Details |
| --- | --- |
| VM A | Ubuntu 22.04 or newer, with `sudo`. |
| Amnezia on VM A | Installed from the Amnezia app and working (AmneziaWG, WireGuard, XRay, …). Its container is called `amnezia-…`, e.g. `amnezia-awg2`. |
| Your own computer | macOS or Linux, with a browser. It does the SSO login; VM A can't, because it has no browser. |
| An AnyConnect account | SAML/SSO login, plus MFA if your organization uses it. |
| Gateway address | What you type into the Cisco client, e.g. `vpn.example.com`. |
| Login group | If the Cisco client offers a choice of groups, the name of the one you use (e.g. `GROUP`). |

### Check these

- [ ] **VM A can reach the gateway** on TCP 443 (UDP 443 too, for better speed).
- [ ] **You have SSH access to VM A** that doesn't depend on Amnezia.
- [ ] **Version 1 of this tool is not installed.** If `sudo anyconnect-chain status` works today, run `sudo anyconnect-chain uninstall` first, with that installed copy. Version 1 recreated containers, and only its own copy can put them back.

---

## 2. Get the tool onto VM A

Pick one:

```bash
# If you have access to the repository:
git clone git@github.com:mugimaru/anyconnect-chain.git
cd anyconnect-chain
```

```bash
# Or copy the single file from your computer:
scp anyconnect_chain.py YOUR_USER@VM_A:~/
```

Everything is in `anyconnect_chain.py`; nothing else is needed.

---

## 3. Install the login tool on your computer

The SSO login runs in a browser on your computer. **openconnect-sso** opens its own browser window, lets you log in (SSO + MFA), and prints a few lines including a **session cookie**, without connecting. You paste those lines into VM A in step 4.

On macOS (it needs Python 3.12):

```bash
brew install python@3.12 pipx
pipx install --python python3.12 openconnect-sso
pipx runpip openconnect-sso install "setuptools<82"
pipx ensurepath
```

Then open a new terminal window and check it:

```bash
openconnect-sso --help
```

> **Already installed with another Python?** Run `pipx uninstall openconnect-sso` first. Typical errors from a wrong install: `pip failed to build package: lxml` (Python too new) and `No module named 'pkg_resources'` (setuptools too new).

**Find your login group** if you don't know it. On your computer, with openconnect installed (`brew install openconnect`), run:

```bash
openconnect --protocol=anyconnect https://vpn.example.com
```

It prints something like `GROUP: [GROUP_A|GROUP_B]:`. Press **Ctrl+C**. Use the group you'd pick in the Cisco client.

Don't run the login yet; the cookie should be fresh. Step 4 tells you when.

> **The cookie is a password.** Anyone holding it can use your VPN session until it expires. Don't paste it into chat, email or tickets. Paste it only into VM A's hidden prompt.

---

## 4. Install on VM A

1. **Run setup** (replace the address and group with yours):

   ```bash
   sudo python3 anyconnect_chain.py setup --install-deps --server https://vpn.example.com --authgroup GROUP
   ```

   It checks VM A, finds the running Amnezia container, installs missing packages (`openconnect`, `dnsmasq-base`, `dnsutils`, …), and installs the tool as `/usr/local/sbin/anyconnect-chain`. It doesn't log in and doesn't change anything else. Success looks like:

   ```text
   Setup complete for amnezia-awg2 on amnezia-dns-net (172.29.172.0/24). Chaining is OFF; nothing on A has changed yet.
   ```

   If several Amnezia VPN containers run, setup lists them; add `--container NAME` for the one your users connect to.

2. **Start the login on VM A:**

   ```bash
   sudo anyconnect-chain login
   ```

   It shows the login command for your computer and waits for its output.

3. **On your computer, log in:**

   ```bash
   openconnect-sso --server vpn.example.com --authgroup GROUP --authenticate
   ```

   Finish the SSO and MFA in the window that opens. The terminal then prints three lines:

   ```text
   HOST=https://…
   COOKIE=…
   FINGERPRINT=…
   ```

4. **Paste those three lines into VM A's prompt** right away, then press **Enter on an empty line**. The input is hidden, so you won't see it.

5. **Wait for the result.** Success looks like:

   ```text
   PASS: AnyConnect carries 104 company networks; company DNS 10.x.x.x answered NOERROR for corp.example.com through the tunnel.
   Logged in: VPN address 10.x.x.x. Chaining is OFF; run 'anyconnect-chain on'.
   ```

   If the gateway rejects the cookie, only the login failed: log in on your computer again and rerun `sudo anyconnect-chain login`. Setup doesn't need repeating.

### Setup options you might need

| Add this to `setup` | When |
| --- | --- |
| `--container NAME` | More than one Amnezia VPN container runs. |
| `--domain corp.example.net` | Company services also live under a domain the VPN doesn't announce. Repeat for each. You can add more later (step 7). |
| `--dns 9.9.9.9` | You want a public resolver other than `1.1.1.1` for everything that isn't a company name. |
| `--useragent "AnyConnect Windows 5.1.2.42"` | The connection fails right after login because the gateway checks the client version. |

Pasting is awkward? `sudo anyconnect-chain login --auth-file /root/auth.txt` reads the three lines from a file only root can read. Delete the file afterwards.

---

## 5. Turn it on

```bash
sudo anyconnect-chain on
```

Success looks like:

```text
PASS: AnyConnect carries 104 company networks; company DNS 10.x.x.x answered NOERROR for corp.example.com through the tunnel.
PASS: Local DNS reaches company DNS through AnyConnect; company names get company answers; public names resolve.
PASS: amnezia-awg2 reaches company DNS through AnyConnect; company names get company answers; public names resolve.
ON: Amnezia clients reach company networks through AnyConnect and resolve company names; everything else is unchanged. …
```

If Amnezia's own DNS (`amnezia-dns`) is installed, one more line follows:

- `PASS: Lookups sent to AmneziaDNS (…) are redirected …`: nothing to do.
- `WARNING: Clients that use AmneziaDNS (…) will not resolve company names …`: chaining is on, but clients with the Amnezia app's **Use AmneziaDNS** setting on can't resolve company names. Turn that setting off in the app and reconnect. Clients that got a config file need a new one, shared with the setting off.

If `on` fails, nothing stays changed and chaining stays off.

---

## 6. Check it with a real client

1. On a phone or laptop, **reconnect** the Amnezia client.
2. Open a company page by its **full name**, e.g. `https://wiki.corp.example.com`. It should load.
3. Open any public site. It should load as before.

Then check the server's view:

```bash
sudo anyconnect-chain status
```

Look for:

```text
Mode: ON
Session: saved 2026-12-08 10:15
Tunnel: ocac0 connected since 2026-12-08 10:15; VPN address 10.x.x.x; MTU 1390
Through AnyConnect: 104 company networks, as the gateway sent them on 2026-12-08 10:15
Company DNS: 10.x.x.x, 10.y.y.y
Company domains: corp.example.com
Other names: 1.1.1.1, directly from A
Gateway: session authentication will expire at …
Amnezia container: amnezia-awg2; bridges br-… (172.29.172.0/24)
```

The `session authentication will expire` line is the time you'll next need to log in again.

### If a company page doesn't open

| What you see | Fix |
| --- | --- |
| The name doesn't resolve | Use the full name, not a short one like `wiki`. |
| Works on one device, not another | Turn off **Private DNS** (Android) or **Secure DNS** / DNS over HTTPS (browsers) on that device, and **Use AmneziaDNS** in the Amnezia app if `on` warned about it. |
| Names under another domain don't resolve | `sudo anyconnect-chain domain add thatdomain.example`, or resolve everything through company DNS (step 7). |

### Recommended: test failure and reboot (during a quiet period)

```bash
sudo systemctl stop anyconnect-chain-tunnel
```

Company pages should now **fail**, while public sites keep working. Company traffic is never sent out directly through VM A instead. Then reconnect; the VPN session is kept:

```bash
sudo systemctl start anyconnect-chain-tunnel
```

```bash
sudo reboot
```

After the reboot, run `sudo anyconnect-chain status` and repeat the client check. A reboot keeps the VPN session, as long as it's back within the gateway's idle timeout (often 30 minutes).

---

## 7. Day to day

### When the VPN session expires

The gateway ends sessions after a while (often 12 hours after login, or after an idle timeout). When that happens:

- Clients **lose company access only**. Public sites keep working.
- `sudo anyconnect-chain status` shows: `The gateway rejected the session (expired or logged off).`

To fix it:

1. On your computer, run the login command from step 4.3 again.
2. On VM A, run `sudo anyconnect-chain login` and paste the three lines.
3. Wait for `Logged in: VPN address …`.

### Common tasks

| Task | Command |
| --- | --- |
| Check everything | `sudo anyconnect-chain status` |
| Test the VPN, company DNS and the container | `sudo anyconnect-chain test` |
| Resolve another company domain | `sudo anyconnect-chain domain add corp.example.net` |
| Stop resolving it | `sudo anyconnect-chain domain remove corp.example.net` |
| Resolve every name through company DNS | `sudo anyconnect-chain dns all` |
| Back to company domains only | `sudo anyconnect-chain dns company` |
| Turn company access off (pause) | `sudo anyconnect-chain off` |
| Resume | `sudo anyconnect-chain on` |
| End the VPN session now | `sudo anyconnect-chain logout` |
| Replace the session (new login) | `sudo anyconnect-chain login` |
| Remove everything | `sudo anyconnect-chain uninstall` |

`off` keeps the VPN session alive until the gateway's idle timeout, so a quick `off` then `on` doesn't need a new login. `logout` ends it immediately.

The list of company networks comes from the gateway on every connect, so changes on the company side apply at the next login or reconnect.

### Resolving everything through company DNS

By default only company domains go to company DNS, so every internal domain the VPN doesn't announce needs `domain add`. To resolve every name through company DNS while the tunnel is up, as the Cisco client does:

```bash
sudo anyconnect-chain dns all
```

- The company then sees every lookup your Amnezia clients make, and its DNS decides the answers (including any filtering it does). Traffic still exits directly from VM A.
- While the tunnel is down or reconnecting, names outside company domains use the public resolver again, so browsing keeps working.
- `sudo anyconnect-chain dns company` switches back.

### Reinstalling or changing Amnezia

Amnezia can be updated or reinstalled from the app as usual. If the app recreates the container on a different Docker network, `status` says `The container's Docker networks changed`; run `sudo anyconnect-chain on` again. A reboot also picks up the new network.

### Updating the tool

```bash
sudo install -m 755 anyconnect_chain.py /usr/local/sbin/anyconnect-chain
sudo anyconnect-chain on   # only if chaining is ON
```

The VPN session is kept, and clients stay connected.

---

## 8. Troubleshooting

### Logs

```bash
sudo journalctl -u anyconnect-chain-tunnel -n 60 --no-pager   # the VPN connection
sudo journalctl -u anyconnect-chain-dns -n 60 --no-pager      # company DNS forwarding
sudo journalctl -u anyconnect-chain -n 60 --no-pager          # restoring ON mode at boot
```

### Common messages

| Message | Cause and fix |
| --- | --- |
| `Missing packages: …` | Add `--install-deps` to `setup`. |
| `An installation by version 1 is present …` | Run `sudo anyconnect-chain uninstall` with the installed version 1 copy, then setup again. |
| `Name the Amnezia VPN container with --container …` | None or several Amnezia VPN containers run. Start yours, or add `--container NAME`. |
| `no such child: sso-v2-login` (on your computer) | Add `--authgroup GROUP` to the openconnect-sso command (step 3 shows how to find it). |
| `Paste all the lines …` / `FINGERPRINT is missing` | Only part of the output was pasted. Paste every line the login tool printed. |
| `The gateway rejected the session` | The session expired or was logged off, or the cookie waited too long. Log in again on your computer, then run `login`. |
| `openconnect exited` | Read the tunnel log. A version check is common: set up again with `--useragent`. |
| `openconnect did not connect within 60 seconds` | VM A can't reach the gateway on 443, or the gateway is slow. Check firewalls, then the tunnel log. |
| `Company DNS (…) did not answer through the tunnel` | The VPN connected but company DNS can't be reached through it. Check the tunnel log. |
| `… did not get company DNS's answer` | Company-name lookups aren't being forwarded. Check the DNS log. |
| `WARNING: Clients that use AmneziaDNS …` | See step 5. |
| `UDP port 20853 is in use` | Another program uses the port this tool's DNS forwarder needs. |
| `Another anyconnect-chain command is running.` | Wait for the other command to finish. |
| `The probe address overlaps an existing route` | Set up again with `--probe-address 198.18.254.10` (any free address in `198.18.0.0/15`). |

### Asking for help

Share the output of `status` and the log commands above. **Never share** `/etc/anyconnect-chain/session.json` or the lines the login tool printed: they contain the session cookie.
