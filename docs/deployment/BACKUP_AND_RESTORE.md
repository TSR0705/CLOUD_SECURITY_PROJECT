# Backup and restore

## Backup

```
cd ~/sug/infrastructure/deploy && sudo ./backup.sh
```

Writes `/var/backups/sug/<UTC timestamp>/`: `sug.pgdump` (PostgreSQL custom format),
`minio-data.tgz` (all object versions) and `secrets.tgz` (secrets and .env, **includes the KEK**:
without it the encrypted clean files cannot be decrypted). Copy the folder off the VM, e.g.
`scp -r` to your laptop. A backup on the same disk does not survive losing the VM.

Not automated yet; schedule with root's crontab if wanted, e.g. daily:
`17 3 * * * /home/ubuntu/sug/infrastructure/deploy/backup.sh >/var/log/sug-backup.log 2>&1`

## Restore (same or new VM)

1. Clone the repository, `cd infrastructure/deploy`, extract `secrets.tgz` here (restores `secrets/` and `.env`).
2. `sudo docker compose up -d postgres minio` and wait until healthy.
3. `sudo docker compose exec -T postgres pg_restore -U sug_admin -d sug --clean --if-exists < sug.pgdump`
4. `sudo docker compose stop minio && sudo docker run --rm -v sug_minio_data:/data -v $PWD:/in alpine sh -c 'rm -rf /data/* && tar -xzf /in/minio-data.tgz -C /data'`
5. `sudo docker compose up -d` and run the post-deployment tests.

Restore has not been rehearsed on the live VM yet; record the first rehearsal in the final report.
