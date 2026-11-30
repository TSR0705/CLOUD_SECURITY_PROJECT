# Security checklist before and after launch

Ticked only when verified on the running deployment (see FINAL_DEPLOYMENT_REPORT.md).

- [ ] Only ports 80/443 (and SSH) reachable from the internet; PostgreSQL, MinIO, ClamAV not published
- [ ] HTTPS certificate valid; HTTP redirects to HTTPS; HSTS header present
- [ ] No development password works (`sug_dev_password`, `*_dev_password`)
- [ ] Scanner MinIO user cannot write any bucket; only the promoter can write clean storage
- [ ] Buckets versioned and not anonymously readable
- [ ] Quarantined and blocked files cannot be downloaded
- [ ] Cross-tenant reads return "not found"; API keys from a suspended organization are refused
- [ ] Revoked API key refused
- [ ] EICAR blocked; `.exe` refused at session creation; spoofed type held for review
- [ ] Owner console requires a staff admin; analyst/auditor get 403
- [ ] Secrets directory is 0700 and not in Git
- [ ] Backup taken and copied off the VM, including the KEK

Known limitations accepted for the developer beta: no e-mail verification or password reset, no
alerting, KEK not in a KMS, MinIO unmaintained (internal only), single VM (no redundancy).
