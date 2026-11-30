# Deployment runbook — Oracle Cloud Always Free

## 1. Oracle account (owner)

Sign up at https://signup.cloud.oracle.com with your own details. Choose the home region
carefully: Always Free Ampere capacity exists only there. Do **not** upgrade to Pay As You Go.

## 2. Network and VM (Oracle Console)

1. Networking → Virtual cloud networks → **Start VCN Wizard** → "Create VCN with Internet
   Connectivity" (defaults).
2. In the public subnet's **Default Security List**, add two ingress rules: source
   `0.0.0.0/0`, TCP, destination ports `80` and `443`. Port 22 is already open.
3. Compute → Instances → **Create instance**
   - Image: **Canonical Ubuntu 24.04** (aarch64)
   - Shape: **VM.Standard.A1.Flex**, 2 OCPU, 12 GB memory (the Always Free maximum)
   - Boot volume: 100 GB (Always Free covers 200 GB in total)
   - Networking: the public subnet, assign a public IPv4 address
   - SSH keys: generate in the browser; Cloud Shell can be used instead of a local SSH client.
4. If you see "Out of host capacity", try another availability domain or later.

## 3. Install (on the VM)

```
sudo apt-get update && sudo apt-get install -y git
git clone --branch main https://github.com/TSR0705/CLOUD_SECURITY_PROJECT.git sug
cd sug/infrastructure/deploy
sudo ./install.sh              # optional argument: your own domain instead of <ip>.sslip.io
sudo ./create-admin.sh         # platform-owner account; you type the password
```

The first build takes 15–30 minutes on 2 ARM cores. ClamAV downloads its signatures on first start.

## 4. Check

- `https://<ip>.sslip.io/welcome` — landing page
- `https://<ip>.sslip.io/readyz` — API, PostgreSQL and storage readiness
- `sudo docker compose ps` — every service `running`/`healthy`, `migrate` and `minio-init` `exited (0)`
- Run [POST_DEPLOYMENT_TESTS.md](POST_DEPLOYMENT_TESTS.md)

## 5. Update / redeploy

```
cd ~/sug/infrastructure/deploy && sudo ./update.sh
```

Rollback: [ROLLBACK_PLAN.md](ROLLBACK_PLAN.md). Backups: [BACKUP_AND_RESTORE.md](BACKUP_AND_RESTORE.md).
