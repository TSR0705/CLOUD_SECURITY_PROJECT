# Azure for Students deployment (backend) + Vercel (frontend)

Status as of 30 Nov 2026. Everything below was done from Azure Cloud Shell (no local tools, no SSH).

## What runs where

| Part                                                                                   | Where                                                         | Cost                           |
| -------------------------------------------------------------------------------------- | ------------------------------------------------------------- | ------------------------------ |
| Dashboard / customer console (Next.js)                                                 | Vercel Hobby, `https://sug-dashboard.vercel.app`              | free                           |
| API, scanner (ClamAV + YARA-X), decision + promotion workers, PostgreSQL, MinIO, Caddy | One Azure VM `sug-vm`, resource group `sug-rg`, Malaysia West | Azure for Students credit      |
| Public backend address                                                                 | `https://sug-gateway-4321.malaysiawest.cloudapp.azure.com`    | included (static IP, free DNS) |

The Vercel site calls the backend server-side through its `/api/v1` proxy (`SUG_API_URL`), so the
browser never talks to the VM directly and no secret is put in a client-side variable.

## Azure resources (all in `sug-rg`)

- VM `sug-vm`: Ubuntu 24.04, `Standard_B2als_v2` (2 vCPU, 4 GB RAM) + 4 GB swap file, 64 GB Standard SSD.
- Network security group `sug-vmNSG`: one inbound rule `allow-web` (TCP 80, 443). No SSH rule; administration
  is done with **Run command** (portal: VM > Operations > Run command, or `az vm run-command invoke`).
- Static Standard public IP with DNS label `sug-gateway-4321`.
- System-assigned managed identity on the VM with the custom role **SUG VM self-stop**
  (`Microsoft.Compute/virtualMachines/read`, `.../deallocate/action`), assigned on the VM only.

Allowed regions for this Azure for Students subscription (policy "Allowed resource deployment
regions"): polandcentral, indiasouthcentral, koreacentral, malaysiawest, indonesiacentral. Malaysia
West was chosen because India South Central has no published retail price yet.

## Keeping the credit alive

Approximate cost (Azure retail price list, Nov 2026): VM $0.0428/h (about $31/month if always on);
disk about $5/month; static IP about $4/month.

- **Idle auto-stop:** `sug-idle-stop.timer` runs every 15 minutes. If Caddy's access log shows no
  `/api/v1/` request for 120 minutes (and the stack has been up at least that long), the VM
  deallocates itself through its managed identity. A deallocated VM has no compute charge; only disk
  and IP (about $9/month) remain. Change the window with `SUG_IDLE_MINUTES` in the service unit.
- Azure's built-in "auto-shutdown" (DevTest Labs schedule) is not available in Malaysia West, which is
  why the self-stop timer exists.
- **Start again:** portal > Virtual machines > `sug-vm` > Start, or `az vm start -g sug-rg -n sug-vm`.
  All containers have `restart: unless-stopped`, so the stack is back about 2-3 minutes after boot.
- When the credit runs out Microsoft disables the subscription; nothing is billed to a card.

## Install procedure used

1. `az group create` / `az vm create ... --nsg-rule NONE` / `az network nsg rule create ... 80 443`.
2. `az vm identity assign`, custom role definition, role assignment scoped to the VM.
3. `az vm run-command invoke --scripts @boot.sh`, where `boot.sh` creates the swap file, installs
   git and jq, clones `main`, unpacks the deployment kit, installs the idle-stop timer and starts
   `infrastructure/deploy/install.sh sug-gateway-4321.malaysiawest.cloudapp.azure.com` as a transient
   systemd unit (`sug-install`) logging to `/var/log/sug-install.log`.
4. Secrets are generated on the VM by `install.sh` (OpenSSL), stay in
   `/opt/sug/infrastructure/deploy/secrets` (directory 0700), and were never printed or copied off the VM.

## Admin account

Create the platform-owner account on the VM yourself (the password must not pass through chat):
portal > `sug-vm` > Run command > RunShellScript is not interactive, so use the Serial console or
temporarily open SSH from your own IP, then `cd /opt/sug/infrastructure/deploy && sudo ./create-admin.sh`.
