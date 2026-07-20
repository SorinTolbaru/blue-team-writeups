# Log Analysis - Compromised WordPress - BTLO, Medium, IR

## Scenario
A WordPress site was compromised. The suspected cause was a vulnerable plugin allowing remote code execution and shell access to the server. The only artifact available was the Apache `access.log`, so the whole attack - recon, admin access, plugin exploitation and web shell - had to be reconstructed from it.

## Tools
- `grep`, `sort`, `uniq`, `awk` - Apache `access.log` parsing
- Public CVE research

## Investigation

**Step 1 - Recon & admin access (Q1-Q2).**
Requests to `/wp-admin/` returned 302 redirects to `wp-login.php`, and there I noticed an unusual parameter: `?itsec-hb-token=adminlogin`. This is the iThemes Security "hide backend" token, so the real admin login URI is `/wp-login.php?itsec-hb-token=adminlogin`. The log also shows a lot of POSTs against it, alternating `200` and `403` (the iThemes lockout kicking in), which points to brute-forcing. One request also carries an injected `UNION ALL SELECT ... xp_cmdshell` payload. To find the tools behind this, I listed the user-agents with `awk -F'"' '{print $6}' access.log | sort | uniq -c | sort -rn`. Three stood out against normal browser traffic: **WPScan** (`v3.8.10`), **sqlmap** (`1.4.11`), and `python-requests/2.24.0`.

![Admin login token](imgs/Log_Analysis_Compromised_WordPress/Log_Analysis_Compromised_Word_Press_admin_login_page.png)

![Attacker tooling](imgs/Log_Analysis_Compromised_WordPress/Log_Analysis_Compromised_Word_Press_attack_tools.png)

**Step 2 - The probed vulnerability (Q3).**
The scenario points at a plugin, so I looked for the plugin requests and their version: `grep "contact-form-7" access.log | grep "ver=" | sort -u | head -5` showed **Contact Form 7 5.3.1**. Searching that version gave **[CVE-2020-35489](https://nvd.nist.gov/vuln/detail/CVE-2020-35489)**, an unrestricted file upload flaw. The attacker then tried to get their file back from the plugin's upload folder (`/contact-form-7/uploads/fr34k.png` and `/uploads/test.png`) - both returned `404`. So the Contact Form 7 attempt failed.

![Contact Form 7 version in plugin requests](imgs/Log_Analysis_Compromised_WordPress/Log_Analysis_Compromised_Word_Press_contact_form_search.png)

![Failed retrieval from Contact Form 7 uploads - all 404](imgs/Log_Analysis_Compromised_WordPress/Log_Analysis_Compromised_Word_Press_contact_form_404.png)

**Step 3 - Actual exploitation & web shell (Q4-Q6).**
If the goal was code execution, the file had to be uploaded somehow, so I checked the POSTs against the plugin: `grep "simple-file-list" access.log | grep POST`. Five minutes after the failed Contact Form 7 attempt, two POSTs one second apart from `python-requests/2.24.0` hit **Simple File List 4.2.2**. The first, `ee-upload-engine.php`, uploads `fr34k.png` - an image, so it passes validation. The second, `ee-file-engine.php`, is the plugin's rename function and turns it into `fr34k.php`. That upload-then-rename is how the plugin gets exploited.

![Two-step upload and rename via python-requests](imgs/Log_Analysis_Compromised_WordPress/Log_Analysis_Compromised_Word_Press_simple_file_list_post.png)

The web shell then sits at `wp-content/uploads/simple-file-list/fr34k.php`. Filtering for it directly (`cat access.log | grep "fr34k.php"`) shows 17 accesses via GET/POST, all returning `200` as the attacker ran commands. The last request, at 06:30:05, returns `404` - the shell was already gone.

![Web shell access - 200s then final 404](imgs/Log_Analysis_Compromised_WordPress/Log_Analysis_Compromised_Word_Press_last_response.png)


## Indicators of Compromise (IOCs)

| Type | Value |
|------|-------|
| Admin login URI (token) | `/wp-login.php?itsec-hb-token=adminlogin` |
| Attacker tools | `WPScan`, `sqlmap` (+ `python-requests` for exploitation) |
| Contact Form 7 CVE | `CVE-2020-35489` |
| Exploited plugin | `Simple File List 4.2.2` |
| Web shell filename | `fr34k.php` (uploaded as `fr34k.png`) |
| Final web shell HTTP status | `404` |

## Lessons Learned
- **User-agent strings show automated tools.** Sorting the user-agents was enough to separate WPScan, sqlmap and python-requests from normal browser traffic. Quick first step in any web log analysis.
- **Follow the POSTs.** Asking how the file actually got on the server pointed me to the POST requests, which showed the two-step upload and rename.
- **The plugin they probe isn't always the one they get in through.** Contact Form 7 returned 404s on every retrieval; the attacker got in via Simple File List. Looking at the failed attempts too made it clear which CVE mattered.
- **One access log covered the whole attack.** Recon, brute-force, the failed exploit, the upload, command execution and cleanup were all in `access.log`.