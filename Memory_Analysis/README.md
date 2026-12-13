## Setting Up Volatility3 (Windows)

Before analyzing the memory dump, I installed Volatility 3 using Python and set up a virtual environment (`.venv`) to keep its dependencies separate from my other projects.

**1. Create and activate a virtual environment**

Open PowerShell in your working directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**2. Install Volatility3**

```powershell
python -m pip install --upgrade pip
pip install volatility3
```

**3. Verify the installation**

```powershell
vol --help
```

If everything installed correctly, you should see Volatility's available commands and plugins.

**Note - Missing Dependencies:**

When I initially set up Volatility, I ran into an issue where certain plugins, such as `windows.registry.hashdump`, weren't working because the `pycryptodome` package was missing.

If you run into similar issues, try installing it manually:

```powershell
pip install pycryptodome
```
<br>

### Introduction

A quick walkthrough of my investigation into the **Memory Analysis Sherlock** on Hack The Box, using Volatility 3 to investigate a Windows memory dump. I wanted to document the basic workflow I followed so I can reuse it in future memory investigations.

### Tool Used:
- [Volatility3](https://github.com/volatilityfoundation/volatility3)

<br>

# Memory_Analysis (HTB Sherlock) - Memory Analysis with Volatility3

![](./screenshots/Memory_Analysis.PNG)

**Hack The Box Initial Information:**

A Windows Endpoint was recently compromised. Thanks to our cutting-edge EDR/IDS solution we immediately noticed it. The alert was escalated to Tier 2 (Incident Responders) for further investigation. As our Forensics expert, you were given the memory dump of the compromised host. You should continue to investigate.

<br>

## 1. Getting System Information

I started by running `windows.info` to get basic information about the system.

```powershell
vol -f .\dump.mem windows.info
```

![](./screenshots/windows.info.PNG)

This plugin provides details like the OS version, architecture, and system time (when the memory dump fired off).
- **OS:** Windows 10 (x64)
- **System Time:** `2022-07-26 18:16:32 UTC`

A good starting point to confirm Volatility can read the memory dump and understand what system you're investigating.

<br>

## 2. Reviewing Running Processes

Next, I started looking through the processes running on the machine.

There are a few useful plugins for this:

**`windows.pslist` - Active processes**

```powershell
vol -f .\dump.mem windows.pslist.PsList > pslist.txt
```

Lists processes from the Windows active process list. May miss hidden or unlinked processes.

**`windows.psscan` - Scan memory for processes**

```powershell
vol -f .\dump.mem windows.psscan.PsScan > psscan.txt
```

Scans memory for process structures. Can help identify hidden or terminated processes.

**`windows.pstree` - Process tree**

```powershell
vol -f .\dump.mem windows.pstree.PsTree > pstree.txt
```

Displays parent-child process relationships and executable paths. Personally my favorite for initial triage because unusual processes and execution locations are easier to spot.

**TIP:** I usually save the outputs of `psscan`, `pslist`, and `pstree` to separate `.txt` files since the results can get pretty lengthy and messy to read directly in the terminal. Having them in text files makes it much easier to search for specific processes, compare results, and organize or highlight anything suspicious during the investigation. Once I've identified a process worth investigating, I can filter Volatility's output by its PID, making the results much smaller and easier to work with directly in the terminal.

<br>

### Suspicious Process

While reviewing `pstree`, I noticed:

- **Process:** `lsass.exe`
- **PID:** `7592`
- **Path:** `C:\Windows\System\lsass.exe`

![](./screenshots/pstree.PNG)

The legitimate `lsass.exe` normally runs from:

`C:\Windows\System32\lsass.exe`

The executable name looked normal, but the path didn't. Definitely worth investigating further.

<br>

## 3. Dumping and Identifying the Process

To investigate the suspicious executable, I used `pslist` with `--dump` to extract its executable image from memory.

```powershell
vol -f .\dump.mem windows.pslist.PsList --pid 7592 --dump
```

![](./screenshots/pslist-dump.PNG)

Then calculated the SHA256 hash of the dumped file:

```powershell
Get-FileHash .\7592.lsass.exe.0x2238edc0000.dmp -Algorithm SHA256
```

**SHA256:** `ac87ce8b5902643dfedf4c3c02b91d7e06743e0bc2f3f87b0a4fbdd6ad111670`

I searched the hash on VirusTotal and found it was associated with **WinPEAS**, a tool commonly used for Windows privilege escalation enumeration.

![](./screenshots/VT.PNG)

- **VirusTotal:** 52/70 vendors flagged the file.
- **Actual tool:** `winPEAS.exe`
- **Masquerading as:** `lsass.exe`

This explained the suspicious executable location.

*Note: A memory-dumped executable isn't always identical to the original file on disk, so its hash may differ.*

<br>

## 4. Identifying the User Account

Next, I wanted to figure out which account was associated with the suspicious process.

**`windows.getsids` - Process user and security groups**

```powershell
vol -f .\dump.mem windows.getsids.GetSIDs --pid 7592
```

![](./screenshots/getsids.PNG)

This identified the account as:

`CyberJunkie`

**`windows.envars` - Process environment variables**

```powershell
vol -f .\dump.mem windows.envars.Envars --pid 7592
```

![](./screenshots/envars.PNG)

This returned additional information:

| Variable | Value |
|---|---|
| `USERNAME` | `CyberJunkie` |
| `USERDOMAIN` | `MSEDGEWIN10` |
| `LOGONSERVER` | `\\MSEDGEWIN10` |
| `USERPROFILE` | `C:\Users\CyberJunkie` |

Looking back, I could have started with `envars` since it provided both the username and machine information. However, `getsids` is still useful when you want to investigate the actual security groups associated with a process.

<br>

## 5. Recovering Password Hashes

Finally, I used `hashdump` to recover local Windows account password hashes.

```powershell
vol -f .\dump.mem windows.registry.hashdump.Hashdump
```

![](./screenshots/hashdump.PNG)

This returned NT hashes for the local accounts, including `CyberJunkie`.

I searched the user's NT hash using CrackStation, which identified the password as: `password123`

![](./screenshots/crackstation.PNG)

Great password hygiene! :)

`hashdump` recovers password hashes, **not plaintext passwords**. CrackStation matched the hash to a known password.

In a real investigation, I would treat these hashes as sensitive and avoid submitting them to public services without authorization.

<br>

## Quick Reference - Volatility 3 Plugins

| Plugin | What it does |
|---|---|
| `windows.info` | System information |
| `windows.pslist` | Lists active processes |
| `windows.psscan` | Scans memory for processes |
| `windows.pstree` | Shows process relationships and paths |
| `windows.pslist --dump` | Extracts an executable from memory |
| `windows.getsids` | Identifies process user and groups |
| `windows.envars` | Shows usernames, paths, and environment variables |
| `windows.registry.hashdump` | Recovers local account password hashes |

<br>

## Basic Memory Triage Workflow

**1. Understand the system** - `windows.info`

**2. Review processes** - `pslist`, `psscan`, `pstree`

**3. Investigate suspicious processes** - Check filenames, paths, PIDs, and parent processes.

**4. Dump and identify executables** - `--dump`, `Get-FileHash`, VirusTotal.

**5. Identify associated accounts** - `getsids`, `envars`.

**6. Investigate credentials if relevant** - `hashdump`.

**System Info -> Process Analysis -> Identify Suspicious Activity -> Dump Executable -> Identify User -> Investigate Credentials**
