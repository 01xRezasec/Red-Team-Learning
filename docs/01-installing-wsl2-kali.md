# Installing WSL 2 and Kali Linux on Windows

This guide documents the initial setup of Kali Linux on Windows using Windows Subsystem for Linux (WSL 2), ending after the first successful package-index update.

> **Scope and safety:** This is a local environment setup guide. Use security tools only in systems you own or have explicit permission to test.

## 1. Install WSL

Open **PowerShell as Administrator** and run:

```powershell
wsl --install
```

Restart Windows if prompted.

Check the WSL installation:

```powershell
wsl --version
wsl --status
```

## 2. Find and install Kali Linux

List the available distributions:

```powershell
wsl --list --online
```

Install Kali Linux:

```powershell
wsl --install -d kali-linux
```

Launch Kali from the Start menu or run:

```powershell
wsl -d kali-linux
```

On first launch, create a Linux username and password. Password characters are not displayed while typing; this is normal.

Check the installed distribution and its WSL version:

```powershell
wsl --list --verbose
```

If Kali is using WSL 1, convert it to WSL 2:

```powershell
wsl --set-version kali-linux 2
```

## 3. Move to the Linux home directory

Inside Kali, run:

```bash
cd ~
pwd
```

- `cd ~` changes to the current Linux user's home directory.
- `pwd` prints the current directory. In this setup, it was `/home/scarynet`.
- Windows drives are mounted under paths such as `/mnt/c`. The Linux home directory is a convenient place for Linux work.

## 4. Update Kali package indexes

Run inside Kali:

```bash
sudo apt update
```

This downloads package metadata. It does **not** upgrade installed packages.

### Troubleshooting: HTTP 403 from the default Kali mirror

During this setup, requests to the default mirror redirected to `kali.download` and returned HTTP 403. General DNS and HTTPS connectivity were working.

The following checks were used:

```bash
getent hosts google.com
getent hosts http.kali.org
curl -I --max-time 10 https://www.google.com
```

Forcing IPv4 still reached the redirect but received HTTP 403 from the Cloudflare edge. The IPv6 connection test failed.

A different Kali mirror, `https://mirror.hacker.nl/kali/`, was then tested:

```bash
curl -I --max-time 15 https://mirror.hacker.nl/kali/dists/kali-rolling/InRelease
```

It returned `HTTP/1.1 200 OK`.

### Configure the tested mirror

The active source file was `/etc/apt/sources.list.d/kali.sources`. A backup was created first:

```bash
sudo cp /etc/apt/sources.list.d/kali.sources /etc/apt/sources.list.d/kali.sources.bak
```

The source configuration used in this setup:

```text
Types: deb
URIs: https://mirror.hacker.nl/kali/
Suites: kali-rolling
Components: main contrib non-free non-free-firmware
Signed-By: /usr/share/keyrings/kali-archive-keyring.gpg
```

It was written with:

```bash
echo "Types: deb
URIs: https://mirror.hacker.nl/kali/
Suites: kali-rolling
Components: main contrib non-free non-free-firmware
Signed-By: /usr/share/keyrings/kali-archive-keyring.gpg" | sudo tee /etc/apt/sources.list.d/kali.sources
```

Then the package indexes were updated:

```bash
sudo apt update
```

The update completed successfully and downloaded the Kali rolling package indexes.

**Security note:** Repository signature verification remained enabled through the official Kali archive keyring. Do not use `trusted=yes`, `--allow-unauthenticated`, or disable APT signature checks to work around mirror errors. Mirror availability can change; consult the official Kali mirror list if this mirror is unavailable.

## References

- [Microsoft: Install WSL](https://learn.microsoft.com/windows/wsl/install)
- [Kali: WSL documentation](https://www.kali.org/docs/wsl/)
- [Kali: Network repositories](https://www.kali.org/docs/general-use/kali-linux-sources-list-repositories/)

---

*Learning log: WSL 2 installation, Kali Linux setup, repository troubleshooting, and successful package-index update.*
