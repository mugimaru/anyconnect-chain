# AnyConnect Chain: setup guide

Give your Outline (and optionally Amnezia) users access to your company network through a Cisco AnyConnect VPN that your server keeps connected.

```text
                                           ┌→ company networks → AnyConnect gateway → company
Outline / Amnezia client → your server (A) ┤
                                           └→ everything else  → directly from A, as today
```

Clients keep using the same access keys. With chaining on:

- **Company sites and servers work** by their full names (e.g. `https://wiki.corp.example.com`). Only the networks your VPN gateway announces go through the VPN.
- **Everything else is unchanged.** It still exits from VM A, and the company never sees those lookups.
- **When the VPN session expires**, company access stops until someone logs in again. Everything else keeps working.

> **Status:** version 1.2.0. The VPN login and connection were tried by hand against a real gateway; the tool itself has automated tests but hasn't been run on a real server yet. Plan for a maintenance window the first time.

**Time needed:** about 30 minutes, plus a re-login whenever the VPN session expires (often every 12 hours).

---

## 1. Before you start

### You need

| What | Details |
| --- | --- |
| VM A | Ubuntu 22.04 or newer, with `sudo`. |
| Outline on VM A | Installed with the standard Outline installer and working. Its Docker container is normally called `shadowbox`. |
| Your own computer | macOS or Linux, with a browser. It does the SSO login; VM A can't, because it has no browser. |
| An AnyConnect account | SAML/SSO login, plus MFA if your organization uses it. |
| Gateway address | What you type into the Cisco client, e.g. `vpn.example.com`. |
| Login group | If the Cisco client offers a choice of groups, the name of the one you use (e.g. `GROUP`). |

### Check these

- [ ] **VM A can reach the gateway** on TCP 443 (UDP 443 too, for better speed).
- [ ] **outline-chain is not installed on VM A.** If it is, run `sudo outline-chain uninstall` first. Both tools manage the same Outline container.
- [ ] **You have SSH access to VM A** that doesn't depend on Outline.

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

   It checks the server, installs missing packages (`openconnect`, `ipset`, `dnsmasq-base`, `dnsutils`, …), and installs the tool as `/usr/local/sbin/anyconnect-chain`. It doesn't log in. Success ends with:

   ```text
   Setup complete. Chaining is OFF; Outline clients have no company access yet.
   ```

   During setup, Outline's container is recreated once with the same keys and settings. Connected clients may need to reconnect. With chaining off, Outline works exactly as before.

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
| `--domain corp.example.net` | Company services also live under a domain the VPN doesn't announce. Repeat for each. You can add more later (step 8). |
| `--dns 9.9.9.9` | You want a public resolver other than `1.1.1.1` for everything that isn't a company name. |
| `--useragent "AnyConnect Windows 5.1.2.42"` | The connection fails right after login because the gateway checks the client version. |
| `--container NAME` | Your Outline container isn't called `shadowbox`. |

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
PASS: Outline reaches company DNS through AnyConnect; company names get company answers; public names resolve.
ON: clients reach company networks through AnyConnect and resolve company names; everything else exits directly through A. …
```

If `on` fails, the server goes back to how it was before.

---

## 6. Check it with a real client

1. On a phone or laptop, **reconnect** the Outline client (same access key as before).
2. Open a company page by its **full name**, e.g. `https://wiki.corp.example.com`. It should load.
3. Open any public site. It should load as before.

Then check the server's view:

```bash
sudo anyconnect-chain status
```

Look for:

```text
Desired mode: ON; setup complete
Session: saved 2026-12-07 10:15
Tunnel: ocac0 connected since 2026-12-07 10:15; VPN address 10.x.x.x; MTU 1390
Through AnyConnect: 104 company networks, as the gateway sent them on 2026-12-07 10:15
Company DNS: 10.x.x.x, 10.y.y.y
Company domains: corp.example.com
Other names: 1.1.1.1, directly from A
Gateway: session authentication will expire at …
```

The `Gateway:` line is the time you'll next need to log in again.

### If a company page doesn't open

| What you see | Fix |
| --- | --- |
| The name doesn't resolve | Use the full name, not a short one like `wiki`. |
| Works on one device, not another | Turn off **Private DNS** (Android) or **Secure DNS** / DNS over HTTPS (browsers) on that device. |
| Names under another domain don't resolve | `sudo anyconnect-chain domain add thatdomain.example` |

### Recommended: test failure and reboot (during a quiet period)

```bash
sudo systemctl stop anyconnect-chain-tunnel
```

Company pages should now **fail**, while public sites keep working. Company traffic is never sent out directly through VM A instead. The tunnel comes back on its own within about 30 seconds.

```bash
sudo reboot
```

After the reboot, run `sudo anyconnect-chain status` and repeat the client check. A reboot keeps the VPN session, as long as it's back within the gateway's idle timeout (often 30 minutes).

---

## 7. Optional: Amnezia users too

If VM A also runs Amnezia (AmneziaWG, XRay, …), give each protocol container the same company access:

```bash
sudo docker ps --format '{{.Names}}' | grep amnezia
sudo anyconnect-chain amnezia add amnezia-awg
```

- Add each protocol container your users connect to.
- Also add `amnezia-dns` if clients use Amnezia's DNS. Otherwise company names won't resolve for them.
- Each `add` keeps a stopped backup copy (`ac-backup-…`) and a snapshot image (`anyconnect-chain/…`). Remove them yourself once clients work.
- If you reinstall a protocol from the Amnezia app, the controller stops that container while chaining is on. Run `amnezia add` for it again.

To undo: `sudo anyconnect-chain amnezia remove amnezia-awg`.

---

## 8. Day to day

### When the VPN session expires

The gateway ends sessions after a while (often 12 hours after login, or after an idle timeout). When that happens:

- Clients **lose company access only**. Public sites keep working.
- `sudo anyconnect-chain status` shows: `The gateway rejected the session (expired or logged off).`

To fix it:

1. On your computer, run the login command from step 4.2 again.
2. On VM A, run `sudo anyconnect-chain login` and paste the three lines.
3. Wait for `Logged in: VPN address …`.

### Common tasks

| Task | Command |
| --- | --- |
| Check everything | `sudo anyconnect-chain status` |
| Test the VPN, company DNS and the containers | `sudo anyconnect-chain test` |
| Resolve another company domain | `sudo anyconnect-chain domain add corp.example.net` |
| Stop resolving it | `sudo anyconnect-chain domain remove corp.example.net` |
| Turn company access off (pause) | `sudo anyconnect-chain off` |
| Resume | `sudo anyconnect-chain on` |
| End the VPN session now | `sudo anyconnect-chain logout` |
| Replace the session (new login) | `sudo anyconnect-chain login` |
| Remove everything and restore Outline as it was | `sudo anyconnect-chain uninstall` |

`off` keeps the VPN session alive until the gateway's idle timeout, so a quick `off` then `on` doesn't need a new login. `logout` ends it immediately.

The list of company networks comes from the gateway on every connect, so changes on the company side apply at the next login or reconnect.

### Updating the tool

```bash
sudo install -m 755 anyconnect_chain.py /usr/local/sbin/anyconnect-chain
sudo systemctl restart anyconnect-chain
```

Clients reconnect within a few seconds; the VPN session is kept.

### Upgrading Outline

The tool turns off automatic updates for the Outline container while it manages it. To upgrade:

1. `sudo anyconnect-chain uninstall`
2. Upgrade Outline the usual way and confirm it works.
3. Run setup again (step 4) and `on`. This needs a new login.

---

## 9. Troubleshooting

### Logs

```bash
sudo journalctl -u anyconnect-chain-tunnel -n 60 --no-pager   # the VPN connection
sudo journalctl -u anyconnect-chain-dns -n 60 --no-pager      # company DNS forwarding
sudo journalctl -u anyconnect-chain -n 60 --no-pager          # the controller
```

### Common messages

| Message | Cause and fix |
| --- | --- |
| `Missing packages: …` | Add `--install-deps` to `setup`. |
| `outline-chain is installed here …` | Run `sudo outline-chain uninstall`, then setup again. |
| `no such child: sso-v2-login` (on your computer) | Add `--authgroup GROUP` to the openconnect-sso command (step 3 shows how to find it). |
| `Paste all the lines …` / `FINGERPRINT is missing` | Only part of the output was pasted. Paste every line the login tool printed. |
| `The gateway rejected the session` | The session expired or was logged off. Log in again on your computer, then run `login`. |
| `openconnect exited` | Read the tunnel log. A version check is common: set up again with `--useragent`. |
| `openconnect did not connect within 60 seconds` | VM A can't reach the gateway on 443, or the gateway is slow. Check firewalls, then the tunnel log. |
| `Company DNS (…) did not answer through the tunnel` | The VPN connected but company DNS can't be reached through it. Check the tunnel log. |
| `… did not get company DNS's answer` | Company-name lookups aren't being forwarded. Check the DNS log. |
| `UDP port 20853 is in use` | Another program uses the port this tool's DNS forwarder needs. |
| `Another anyconnect-chain command is running.` | Wait for the other command to finish. |
| `The probe address overlaps an existing route` | Set up again with `--probe-address 198.18.254.10` (any free address in `198.18.0.0/15`). |

### Asking for help

Share the output of `status` and the log commands above. **Never share** `/etc/anyconnect-chain/session.json` or the lines the login tool printed: they contain the session cookie.
