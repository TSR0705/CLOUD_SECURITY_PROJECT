# Post-deployment tests

Run against the public URL. Record each result in FINAL_DEPLOYMENT_REPORT.md only after it was
observed. Use the EICAR test string, never real malware.

| #   | Test                                                | Expected                                               |
| --- | --------------------------------------------------- | ------------------------------------------------------ |
| 1   | Open `/`                                            | Redirect to `/welcome`                                 |
| 2   | Sign up at `/console/signup`                        | Console with onboarding checklist                      |
| 3   | Sign out, sign in; wrong password                   | Signed in; "Invalid e-mail or password"                |
| 4   | Create project (Documents preset)                   | Project listed                                         |
| 5   | Create API key                                      | Shown once; list shows prefix only                     |
| 6   | Upload clean PDF via API                            | 202, then PROMOTED                                     |
| 7   | File detail                                         | Decision, identity (version id, SHA-256, size), checks |
| 8   | Download PDF                                        | 200, SHA-256 equals the original                       |
| 9   | Upload EICAR                                        | BLOCKED, MALWARE_DETECTED; download refused            |
| 10  | `setup.exe`                                         | Refused at session creation                            |
| 11  | Text renamed `.pdf`                                 | IN_REVIEW; download refused                            |
| 12  | Second customer opens first customer's project/file | Not found                                              |
| 13  | Revoke key, reuse it                                | 401                                                    |
| 14  | Owner console: suspend org, use its key, reactivate | 401 while suspended, works after                       |
| 15  | Analyst/auditor on `/api/v1/admin/*`                | 403                                                    |
| 16  | `sudo docker compose stop clamav`, upload           | Not ALLOW (fails closed); start ClamAV again           |
| 17  | `sudo docker compose restart`                       | Data still present                                     |
| 18  | Ports: `nc -zv <ip> 5432 9000 3310` from outside    | All refused/filtered                                   |
| 19  | Audit log                                           | Events for the steps above; chain verifies             |
