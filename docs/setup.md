# Set up Orbyn Compute

Start here if someone already runs [Orbyn Engine](https://github.com/orbyn-dev/orbyn-engine)
and a Compute Hub for you. For a private installation, start with
[the operator guide](deployment.md). For a disposable multi-app environment,
follow [Orbyn's local setup](https://github.com/orbyn-dev/orbyn-doc/blob/main/docs/local-setup.md#4-orbyn-compute).

## Choose a role

| Your machine | Local role | What to install |
| --- | --- | --- |
| Laptop submitting work or running an MCP client | `client` | CLI or Desktop. No Docker, Postgres or local Hub needed. |
| Computer that submits and runs jobs | `both` | CLI or Desktop plus a runtime for the selected jobs. |
| Dedicated execution machine | `node` | CLI and a runtime. Prefer a scoped worker credential. |
| Server coordinating machines | Separate Hub service | Follow [deployment](deployment.md). Hosting a Hub does not donate CPU to the fleet. |

A new policy defaults to `client` with sharing off. Selecting `both` or
`node` with `node init` **enables sharing** when the daemon runs. Only
add computers you control. A worker can read the files and commands it runs.

## Install from source

This checkout is pre-release. At the December 2026 check there were no
[GitHub releases](https://github.com/orbyn-dev/orbyn-compute/releases) or
remote Git tags. The [shell](../scripts/install.sh) and
[PowerShell](../scripts/install.ps1) installers expect a separate release
server with archives and `SHA256SUMS`. Its public downloads could not be
verified. Use a reviewed source checkout.

Install Git and current stable Rust with Cargo. The locked SQLx 0.9.1
dependencies require Rust 1.94 or newer. From the repository root on
Windows, macOS or Linux, run

```sh
cargo install --locked --path crates/compute-cli
orbyn-compute --help
orbyn-compute presets
```

If the command is missing, add Cargo's bin directory to your PATH. The
usual location is `$HOME/.cargo/bin` or `%USERPROFILE%\.cargo\bin`.
For a build without installing, use `cargo build --locked --bin orbyn-compute`
and run `target/debug/orbyn-compute` or `target\debug\orbyn-compute.exe`.

### Optional native Desktop app

Install Node.js 22 or newer and the [Tauri 2 platform prerequisites](https://v2.tauri.app/start/prerequisites/).
Build the UI first so the native binary can embed it.

```sh
npm --prefix desktop ci
npm --prefix desktop run build
cargo build --locked --release --manifest-path desktop/src-tauri/Cargo.toml --features custom-protocol
```

Run `desktop/src-tauri/target/release/orbyn-compute-desktop` (add `.exe` on
Windows). This builds a native executable. Packaging and distribution signing
are separate steps. Desktop starts an embedded daemon or attaches to an
existing one. Closing the window leaves the tray process running. Use Quit
to stop an embedded daemon. An external service keeps running independently.

The Web Dashboard is a different client. Open your operator's Hub URL and
use **Settings → Account → Connect Web Dashboard** with an authorized session
token. It stays in memory. Never use the Hub's private Engine token here.
Use Desktop or CLI for device approval, local configuration, decrypted logs
and artifacts. Opening a browser does not start a worker.

## Sign in on the submitting device

Ask the operator for two **public** origins, Engine for identity and Hub for
jobs. Use HTTPS without paths. Plain HTTP only works with literal loopback
addresses such as `127.0.0.1` and `[::1]`. The following examples assume
both services are on this computer. Replace both URLs for remote machines.

In Desktop, choose **Settings → Account** and select **Create Account** or
**Sign In**. In the CLI, supply the password through `ORBYN_PASSWORD` using
your secret manager, then clear it after use. Avoid command-line passwords.
The CLI's interactive prompt may echo input. Treat invites, codes,
`identity.json`, `pending-signup.json` and worker credential files as private.

For a new account, replace the example email and code. Add `--invite` with
the operator-provided invite if sign-up is restricted.

```sh
orbyn-compute signup --email user@example.org --engine http://127.0.0.1:8080 --hub http://127.0.0.1:19090
orbyn-compute verify-email --code XXXX-XXXX
```

Check the mailbox for an eight-character verification code. For local test
accounts the Engine operator retrieves it from the development mail worker.
Request another with `orbyn-compute verify-email --resend` on the same
computer. Successful verification signs you in. If you already have an
account, use

```sh
orbyn-compute login --email user@example.org --engine http://127.0.0.1:8080 --hub http://127.0.0.1:19090
orbyn-compute devices status
```

### Enroll a device and connect encrypted data

Run `orbyn-compute devices status` after sign-in. A trusted device can already
use its permitted account features. If it is pending, open **Settings → Account**
to request an eight-digit code or a link to Devices. After a timeout, choose
**Check again** before resending. Older servers without capability discovery retain legacy email and pairing options.
Always check the resulting device status. On a status-only server the
email code cannot approve a device. Use an offered link or signed pairing instead.
If no option appears, update Engine to a version with device capabilities and
choose **Check again**. Existing enrollment remains valid.

For optional desktop diagnostics, build with `VITE_COMPUTE_KEY_STATUS=true`.
This displays the verified peer count and marks encrypted object access as
unconfirmed. Omit the setting and rebuild to hide it. This display never reads
or creates keys, submits work or enables sharing.

To pair two enrolled devices, choose **Connect encrypted data** beside the
other device in **Settings → Account** or use the CLI below. Pairing verifies
peers. Compute checks key access separately when submitting encrypted objects.
No worker permissions change.

1. Sign in on the receiving device.
2. On an already trusted device, run `orbyn-compute devices list`. Check the
   machine name and ID. Run `orbyn-compute devices approve DEVICE_ID`.
3. Run `orbyn-compute devices status --wait` on the receiving device.
   Compare the six digits on both screens. Confirm first on the trusted
   device and then on the new one, only if they match. On mismatch, stop
   and cancel the pairing. Check `orbyn-compute devices status` again.

Desktop offers the same approval flow in **Settings → Account**. For
headless sign-in, **Generate 60s Pairing Code** on a signed-in Desktop and
run `orbyn-compute pair --code XXXX-XXXX --hub https://hub.example.org --role client`
on the new machine. This single-use code supplies sign-in details. The
account password and normal device approval still apply. With no existing
policy, `pair` defaults to `client` and sharing stays off. Keep `--role client`
in the copied command for compatibility with older CLIs. Choose `--role node`
or `--role both` only if you want this new machine to run jobs. Pairing always
preserves an existing policy, including its sharing setting and local limits.

## Add a worker

Choose a scoped worker or a signed-in machine. Only the worker needs Docker
for container jobs. Run `docker info` under the same user that will start the
daemon. The stock daemon probes the `docker` executable at startup and calls
`docker run`. A Podman installation alone does not change this executable.
If you use a compatible shim, verify both commands under that account.

### Share a signed-in desktop

Signing in lets you submit work to existing workers. To contribute this computer,
open **This Machine** and set CPU, RAM, storage, concurrency and sandbox limits.
**Apply Budget** saves limits without enabling sharing. Select **Review sharing**,
check the limits and permissions, then select **Enable sharing**. The daemon
checks the current Engine identity and local runtime. If it refuses, resolve the
connection or runtime issue and retry. A browser dashboard cannot enable sharing.

Choose **Drain** to stop taking new jobs and let current work finish. Choose
**Pause** or turn sharing off to cancel active leases and close shells. Both
local stops persist after restart. Only a local **Resume** or turning sharing
on again can undo a local stop. A remote resume can undo a remote pause from
the same worker identity. Wait for the worker to confirm readiness before submitting work.
To remove that permission while already paused,
select **Pause** locally. Remote edits can only lower existing resource limits.

Find appearance and notification preferences in **Settings → Appearance**.
**Settings → About → Copy diagnostics** copies only daemon, sharing, container
runtime and disk guard flags. Review the summary before sending it to support.

### Dedicated worker with limited credentials

On a trusted submitting device, issue the credential into a private directory
outside all synced workspaces. The file contains a private worker key. Copy
it securely to the worker and restrict access to its service account.

```sh
orbyn-compute worker issue-cert --name build-01 --ttl-days 30 --out build-01.json
orbyn-compute worker list
```

On the dedicated machine, from the directory containing that credential, run

```sh
orbyn-compute node init --role node --mode shared --cpu 4 --ram 8GiB --storage 20GiB --min-free-disk 15GiB --sandbox container
orbyn-compute node limits show
orbyn-compute node start --scoped-cert build-01.json
```

The worker connects outbound to the Hub recorded in its credential. It
does not need your account password or the server's internal token. Use a
Hub URL reachable from the worker. Loopback points to the worker itself.
Rotate before expiry. To disconnect the worker and revoke its certificate,
run `orbyn-compute worker revoke build-01` on the trusted device.

### Signed-in machine that also submits jobs

After sign-in and approval, quit Desktop or stop the existing daemon before
changing the role. Inspect the current policy first. `node init` rewrites
the selected limits. Switching a submitter to `node` also deletes its local
account object key. Choose `both` to keep submitting.

```sh
orbyn-compute node limits show
orbyn-compute node init --role both --mode shared --cpu 4 --ram 8GiB --storage 20GiB --min-free-disk 15GiB --sandbox container
orbyn-compute node start
```

Keep the command running, or reopen Desktop instead. To run at login, inspect
`orbyn-compute service install --help` and `orbyn-compute service status`.
The service starts `node start`. A scoped service also needs access to the
credential path via `ORBYN_COMPUTE_SCOPED_CERT` in its own environment.

Choose `dedicated` for a machine reserved for jobs or `idle-only` for one
that should wait until idle. Use `node drain` to finish current work and
decline new jobs, `node pause` to stop active work, and `share on` or
`share off` to toggle sharing within a worker role.

### Native processes require explicit trust

The default container runs as a non-root user with network disabled, dropped
capabilities and a mounted job workspace. Optional cache mounts persist
between jobs. Make dependencies available in the image or approved caches.
A container job never silently falls back to a native process.

Native jobs run as the daemon user, can access its files and network, and
need host tools on PATH. Use them only for trusted workloads on a suitable
machine. To opt in, stop the worker and change both the local hard ceiling
and active budget on that worker.

```sh
orbyn-compute node limits set --ceiling --sandbox process
orbyn-compute node limits set --sandbox process
orbyn-compute node limits show
```

Restart the worker in its original credential mode. A submitter must also
request `--sandbox process`, for example
`orbyn-compute run --node build-01 --sandbox process -- git --version`
on a worker with Git installed. To revoke native execution, stop the worker,
repeat both limit commands with `container`, verify the limits and restart.
Remote shell access is a separate local opt-in.

## Verify the first job

In a second terminal on the trusted submitting device, run

```sh
orbyn-compute nodes
orbyn-compute run --image alpine:3.20 --no-warm-cache -- echo compute-ready
orbyn-compute jobs
```

Expect a ready worker, the text `compute-ready` and a completed job. Use an
approved image already available to the worker if it cannot pull this one.
For a real job, review the files you send before using `--sync` or `test`.
Use `status JOB_ID`, `logs JOB_ID`, `explain JOB_ID` or
`artifacts JOB_ID --output results` after `orbyn-compute` to inspect it.
Run `orbyn-compute mcp print-config` on the submitting device to connect
an agent. See the [MCP guide](../crates/compute-mcp/README.md).

## Troubleshoot

| Symptom | Check |
| --- | --- |
| No verification email | Confirm the address, resend once, then ask the Engine operator to check the [mail worker](deployment.md#identity-and-email). |
| Authenticated but pending | Choose a supported option in Settings → Account. If none appear, check Engine compatibility and retry. A sign-up code cannot approve a device. |
| No capable node | Check role, sandbox, OS, architecture, CPU, free disk and Docker under the daemon user. Restart the daemon after starting Docker. |
| Matching nodes offline | Check the worker process, Hub address, certificate expiry, sharing, battery state and quiet hours. |
| Queue paused or full | Inspect `orbyn-compute queue status`. Resume only an intentionally paused queue you control. |
| Daemon already running | Use the existing Desktop tray process or service. Only one daemon owns the local IPC endpoint. |
| Hub ready but requests fail | Ask the operator to verify [private session checks](deployment.md#verify-the-installation) and confirm both public URLs refer to the same environment. |
