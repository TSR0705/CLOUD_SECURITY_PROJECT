# Rollback plan

1. **Application rollback** (bad code, data intact):
   ```
   cd ~/sug && git log --oneline -5
   git checkout <previous-good-commit>
   cd infrastructure/deploy && sudo docker compose build && sudo docker compose up -d
   ```
   Migrations only move forward; if the bad release added a migration, restore the database
   backup taken before the update instead.
2. **Data rollback**: restore the latest backup ([BACKUP_AND_RESTORE.md](BACKUP_AND_RESTORE.md)).
3. **Take the service offline**: `sudo docker compose stop caddy` (stops public access, keeps data).
4. **Remove the deployment completely**: `sudo docker compose down` (keeps volumes) or
   `sudo docker compose down -v` (**deletes all data**), then terminate the VM in the Oracle
   Console. Always Free resources cost nothing while they exist.
